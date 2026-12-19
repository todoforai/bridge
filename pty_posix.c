#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "pty.h"
#include "env_path.h"
#include "policy.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#if defined(__APPLE__) || defined(__FreeBSD__)
#  include <util.h>
#else
#  include <pty.h>
#endif

#if defined(__APPLE__)
#  include <libproc.h>
#  include <sys/proc_info.h>
#endif

// Child environment that is the same for every spawn, computed ONCE in the
// parent. bridge_build_tools_path() stats a dozen candidate dirs and walks
// ~/.nvm; bridge_ensure_askpass() reads/rewrites a script. Doing that in the
// forked child before exec put it on every RUN's critical path — measured
// ~0.8 s per spawn on a swapped Intel Mac, versus 3 ms for forkpty+sh — and
// meant malloc/stat/mkdir after fork. The result cannot change while the
// bridge runs except by the user installing a package manager, which the
// next bridge start picks up.
static const char *g_tools_path;
static const char *g_askpass;
static pthread_once_t env_once = PTHREAD_ONCE_INIT;

static void spawn_env_init(void) {
    g_tools_path = bridge_build_tools_path();   // NULL ok: keep inherited PATH
    // Command shims (agent-browser guard) go first so they shadow the real
    // binaries for agent shells; the tool scan keeps the plain PATH.
    char *shims = bridge_ensure_shims();
    const char *base = g_tools_path ? g_tools_path : getenv("PATH");
    if (shims && base) {
        size_t n = strlen(shims) + strlen(base) + 2;
        char *p = malloc(n);
        if (p) { snprintf(p, n, "%s:%s", shims, base); free((char *)g_tools_path); g_tools_path = p; }
    }
    free(shims);
    g_askpass = bridge_ensure_askpass();        // NULL ok: no askpass routing
}

// Only probe trusted absolute paths, never the workspace or the login shell.
static const char *default_shell(const char *bin, const char *usr_bin) {
    if (access(bin, X_OK) == 0) return bin;
    if (access(usr_bin, X_OK) == 0) return usr_bin;
    return "/bin/sh";
}

const char *bridge_pty_resolve_shell(const char *shell) {
    if (shell && *shell) return shell;
    const char *override = getenv("BRIDGE_SHELL");
    if (override && override[0] == '/') return override;
    return default_shell("/bin/bash", "/usr/bin/bash");
}

static int spawn_child(bridge_pty_t *p, const char *shell, const char *cwd, int no_echo,
                       int keep_fd, void (*child)(void *), void *ctx) {
    shell = bridge_pty_resolve_shell(shell);
    pthread_once(&env_once, spawn_env_init);
    // Pre-build termios so the slave starts in the desired mode. Setting echo
    // from the child after fork races against the parent's first write.
    //
    // Everything is stated explicitly: a zeroed struct means "disabled", never
    // "default", so any behavior we rely on must be written down here. (This
    // used to go through cfmakeraw() + a re-enable of ICANON|ISIG|IEXTEN, which
    // netted out to exactly the flags below — but left c_cc all-zero, i.e.
    // `intr = <undef>`. ISIG with no VINTR is inert, so the `\x03` the UI and
    // agent send for Ctrl+C reached the command as ordinary stdin data instead
    // of raising SIGINT. Hence: no derive-then-undo, just the intended mode.)
    struct termios t = {0};
    t.c_iflag = ICRNL;                      // CR→NL on input; no IXON — a stray ^S must not freeze a run
    t.c_oflag = OPOST | ONLCR;
    t.c_cflag = CREAD | CS8 | B38400;
    // Canonical mode from the start: VEOF (^D) releases a stdin reader and
    // erase/kill work for INPUT. ICANON caps a line at MAX_CANON (1024 on
    // macOS) and drops the rest, so the bridge only ever types short lines:
    // the init line and a RUN's `. '<file>'` (see RUN staging in main.c).
    t.c_lflag = ISIG | ICANON | IEXTEN;
    if (!no_echo) t.c_lflag |= ECHO | ECHOE | ECHOK;

    // Control characters ISIG/ICANON act on. Conventional values (Linux/macOS
    // <sys/ttydefaults.h>), spelled out rather than included for portability.
    t.c_cc[VINTR]  = 0x03;                  // ^C  — SIGINT: the interrupt path
    t.c_cc[VQUIT]  = 0x1c;                  // ^\  — SIGQUIT
    t.c_cc[VEOF]   = 0x04;                  // ^D  — EOF, releases a blocked stdin reader (parked step: ICANON on)
    t.c_cc[VERASE] = 0x7f;
    t.c_cc[VKILL]  = 0x15;
    t.c_cc[VMIN]   = 1;
    t.c_cc[VTIME]  = 0;
    // ^Z stays disabled: the shell runs without job control and no wire message
    // sends SIGCONT, so a stopped run would hang until its deadline — invisible
    // to the pause detector, which only recognizes tasks blocked in n_tty_read.
    t.c_cc[VSUSP]  = _POSIX_VDISABLE;

    // A real window size: forkpty's default is 0x0, and a tool that divides by
    // the column count then breaks — ora (lingui, npm tooling) computes
    // Infinity lines to clear and writes `CSI 1A CSI 0K` forever, 0.7 MB/s,
    // never finishing. Wide, so `ps`/`docker ps` style tables are not cut at 80.
    struct winsize ws = { .ws_row = 50, .ws_col = 200 };
    int master_fd = -1;
    pid_t pid = forkpty(&master_fd, NULL, &t, &ws);
    if (pid < 0) return -1;

    // Non-blocking master: bridge_pty_read() returns 0 on EAGAIN so the
    // event loop can drain other sessions / WS frames without parking on
    // a quiet PTY. Set in parent only — child execs the shell.
    if (pid > 0) {
        (void)fcntl(master_fd, F_SETFD, FD_CLOEXEC);
        int fl = fcntl(master_fd, F_GETFL, 0);
        if (fl >= 0) (void)fcntl(master_fd, F_SETFL, fl | O_NONBLOCK);
    }

    if (pid == 0) {
        // Long-lived spares must not keep sockets or other PTY masters open.
#if defined(__linux__) && defined(SYS_close_range)
        if ((keep_fd > 3 && syscall(SYS_close_range, 3, keep_fd - 1, 0) != 0) ||
            syscall(SYS_close_range, keep_fd >= 3 ? keep_fd + 1 : 3, ~0U, 0) != 0)
#endif
        {
            int limit = getdtablesize();
            for (int fd = 3; fd < limit; fd++) if (fd != keep_fd) close(fd);
        }
        // SIG_IGN dispositions survive exec. A bridge launched by nohup / a
        // service manager / `&` under a non-interactive shell ignores SIGINT
        // (and HUP/QUIT), so every PTY child inherited "ignore ^C" and the
        // interrupt path (`\x03` → VINTR → SIGINT to the fg pgrp) was inert.
        // Reset to default in the child so the shell and its commands are
        // interruptible; this is what a login shell does for its children.
        signal(SIGINT,  SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGHUP,  SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        if (cwd && *cwd) {
            // Caller validates cwd up-front; failure here is unexpected.
            if (chdir(cwd) != 0) _exit(2);
        }
        // Inherit the parent's environment (HOME, USER, locale, language
        // managers, etc.) so commands behave like a real shell. Override
        // only what we need: empty PS1/PS2 keep prompts out of OUTPUT, and
        // TERM is normalized for line-disciplined scanning.
        setenv("TERM", "xterm-256color", 1);
        setenv("PS1", "", 1);
        setenv("PS2", "", 1);
        // Before Bash reads history (even when invoked as sh), not just at exit.
        setenv("HISTFILE", "/dev/null", 1);
        // Bridge RUNs are automated even though they execute inside a PTY.
        // Keep common CLIs from opening interactive pagers such as less(1),
        // which otherwise park the step at "(END)" and require injected `q`.
        setenv("PAGER", "cat", 1);
        setenv("GH_PAGER", "cat", 1);
        setenv("GIT_PAGER", "cat", 1);
        setenv("MANPAGER", "cat", 1);
        setenv("SYSTEMD_PAGER", "cat", 1);
        setenv("AWS_PAGER", "", 1);
        // A Finder/launchd-started bridge has no locale at all. Bash's
        // readline then reads UTF-8 bytes as meta keys (convert-meta), so
        // `echo '→ x'` loses its closing quote and the RUN sits at PS2 until
        // the timeout with no output. Only fill in a UTF-8 ctype when the
        // user has set no locale.
        if (!getenv("LC_ALL") && !getenv("LC_CTYPE") && !getenv("LANG")) {
#ifdef __APPLE__
            setenv("LC_CTYPE", "UTF-8", 1);
#else
            setenv("LC_CTYPE", "C.UTF-8", 1);
#endif
        }
        // Make HostDesktop-installed tools discoverable (cached, see spawn_env_init).
        if (g_tools_path) setenv("PATH", g_tools_path, 1);
        // Route sudo -A / ssh password prompts through a visible tty read
        // (see bridge_ensure_askpass). SSH_ASKPASS_REQUIRE=force makes ssh
        // use it even with a tty; sudo still needs -A (RUN wrapper adds it).
        if (g_askpass) {
            setenv("SUDO_ASKPASS", g_askpass, 1);
            setenv("SSH_ASKPASS", g_askpass, 1);
            setenv("SSH_ASKPASS_REQUIRE", "force", 1);
        }
        // Device policy: confine this process tree (Linux Landlock). A jail
        // that can't be applied is fatal — running unconfined would silently
        // void the policy.
        if (bridge_policy_jail_child() != 0) _exit(3);
        if (child) { child(ctx); _exit(126); }
        // bash: skip /etc/profile + ~/.bashrc — the rc files (prompt helpers,
        // nvm/conda init, …) cost tens to hundreds of ms per one-shot RUN and
        // the wrapper sets everything it needs (PS1/PS2/PATH/pagers) itself.
        const char *base = strrchr(shell, '/'); base = base ? base + 1 : shell;
        int is_bash = strcmp(base, "bash") == 0;
        char *argv[] = { (char *)shell, is_bash ? "--norc" : NULL, is_bash ? "--noprofile" : NULL, NULL };
        execvp(shell, argv);
        _exit(1);
    }

    p->master_fd = master_fd;
    p->child_pid = pid;
    p->alive = 1;
    return 0;
}

int bridge_pty_spawn(bridge_pty_t *p, const char *shell, const char *cwd, int no_echo) {
    return spawn_child(p, shell, cwd, no_echo, -1, NULL, NULL);
}

int bridge_pty_spawn_child(bridge_pty_t *p, const char *cwd, int keep_fd, void (*child)(void *), void *ctx) {
    return spawn_child(p, NULL, cwd, 1, keep_fd, child, ctx);
}

int bridge_pty_spawn_detached(const char *shell, const char *cmd, const char *cwd) {
    shell = bridge_pty_resolve_shell(shell);
    pthread_once(&env_once, spawn_env_init);
    // fork → setsid → fork: the grandchild is reparented to init (never ours
    // to reap, survives a daemon restart) and, being no session leader, can
    // never reacquire a controlling tty. A close-on-exec pipe carries the
    // grandchild's setup/exec errno back, so a bad cwd or missing shell is
    // reported instead of "launched".
    int ep[2];
    if (pipe(ep) < 0) return -1;
    fcntl(ep[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid < 0) { int e = errno; close(ep[0]); close(ep[1]); errno = e; return -1; }
    if (pid == 0) {
        close(ep[0]);
        if (setsid() < 0) { int e = errno; (void)!write(ep[1], &e, sizeof e); _exit(1); }
        pid_t gc = fork();
        if (gc < 0) { int e = errno; (void)!write(ep[1], &e, sizeof e); _exit(1); }
        if (gc > 0) _exit(0);   // intermediate: its only job was the fork
        signal(SIGINT,  SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGHUP,  SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGPIPE, SIG_DFL);
        int devnull = open("/dev/null", O_RDWR);
        if (devnull < 0 || dup2(devnull, 0) < 0 || dup2(devnull, 1) < 0 || dup2(devnull, 2) < 0) {
            int e = errno; (void)!write(ep[1], &e, sizeof e); _exit(1);
        }
        // Drop every other inherited descriptor (the daemon's websocket, PTY
        // masters, …): a long-lived login must not keep them alive.
        {
            long maxfd = sysconf(_SC_OPEN_MAX);
            if (maxfd < 0 || maxfd > 65536) maxfd = 65536;
            for (int fd = 3; fd < maxfd; fd++) if (fd != ep[1]) close(fd);
        }
        if (cwd && *cwd && chdir(cwd) != 0) { int e = errno; (void)!write(ep[1], &e, sizeof e); _exit(1); }
        if (g_tools_path) setenv("PATH", g_tools_path, 1);
        if (bridge_policy_jail_child() != 0) { int e = EPERM; (void)!write(ep[1], &e, sizeof e); _exit(1); }
        execl(shell, shell, "-c", cmd, (char *)NULL);
        int e = errno; (void)!write(ep[1], &e, sizeof e);
        _exit(1);
    }
    close(ep[1]);
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    // EOF on the pipe = exec happened (CLOEXEC closed our end); bytes = errno.
    int child_err = 0; ssize_t n;
    while ((n = read(ep[0], &child_err, sizeof child_err)) < 0 && errno == EINTR) {}
    close(ep[0]);
    if (n > 0) { errno = child_err ? child_err : EIO; return -1; }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) { errno = EAGAIN; return -1; }
    return 0;
}

void bridge_pty_resize(bridge_pty_t *p, uint16_t rows, uint16_t cols) {
    struct winsize ws = { .ws_row = rows, .ws_col = cols, 0, 0 };
    (void)ioctl(p->master_fd, TIOCSWINSZ, &ws);
}

static long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int bridge_pty_write_input(bridge_pty_t *p, const void *buf, size_t len) {
    return bridge_pty_write_all(p, buf, len);
}

long bridge_pty_write_input_nb(bridge_pty_t *p, const void *buf, size_t len) {
    for (;;) {
        ssize_t n = write(p->master_fd, buf, len);
        if (n >= 0) return (long)n;
        if (errno == EINTR) continue;
        return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    }
}

int bridge_pty_kill_tree(bridge_pty_t *p) {
    if (!p->alive) return 0;               // reaped: the pid may be reused
    int sent = 0;
    pid_t fg = p->master_fd >= 0 ? tcgetpgrp(p->master_fd) : -1;
    if (fg > 1 && fg != p->child_pid) sent |= kill(-fg, SIGKILL) == 0;
    sent |= kill(-p->child_pid, SIGKILL) == 0;   // forkpty: shell leads its group
    sent |= kill(p->child_pid, SIGKILL) == 0;
    return sent;
}

int bridge_pty_write_all(bridge_pty_t *p, const void *buf, size_t len) {
    const uint8_t *b = buf;
    size_t written = 0;
    long deadline = 0;   // set on first EAGAIN; 5 s of no input progress
    while (written < len) {
        ssize_t n = write(p->master_fd, b + written, len - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                // Master is O_NONBLOCK and the PTY input buffer is full (child
                // stopped / not reading stdin). Wait for writability with a
                // deadline instead of spinning — a wedged child must fail the
                // write, not freeze the whole single-threaded bridge.
                //
                // Also drain the master while waiting: with ECHO on (a command
                // ran `stty echo`) the line discipline echoes every input byte
                // into the pty OUTPUT queue, which is ~1 kB on macOS. Nobody
                // reads it from inside this loop, so a >1 kB wrapper stalls at
                // ~1022 bytes, POLLOUT never fires and the step dies as
                // "failed to deliver" (Linux hides it with a 64 kB queue).
                // Dropping those bytes is safe for a RUN wrapper: the shell
                // executes nothing before the newline, so anything arriving
                // mid-write is echo, and begin-sentinel draining discards
                // pre-marker output anyway.
                long now = mono_ms();
                if (!deadline) deadline = now + 5000;
                if (now >= deadline) { errno = ETIMEDOUT; return -1; }
                struct pollfd pf = { .fd = p->master_fd, .events = POLLOUT | POLLIN };
                int pr = poll(&pf, 1, (int)(deadline - now));
                if (pr > 0 && (pf.revents & POLLOUT)) { deadline = 0; continue; }
                if (pr > 0 && (pf.revents & POLLIN)) {
                    uint8_t sink[1024];
                    (void)!read(p->master_fd, sink, sizeof sink);
                    continue;
                }
                errno = ETIMEDOUT;
                return -1;
            }
            return -1;
        }
        written += (size_t)n;
    }
    return 0;
}

// Canonical (line) mode on/off — on the master; Linux and XNU both route
// TCSETS on a pty master to the shared line discipline.
//
// The bridge only turns it back on (before typing a RUN): ICANON is set at
// spawn, but a previous command may have run `stty -icanon` and left. Skipped
// when ISIG/IEXTEN are gone too — a program put the tty in raw mode and owns it.
int bridge_pty_set_canon(bridge_pty_t *p, int on) {
    struct termios t;
    if (tcgetattr(p->master_fd, &t) != 0) return -1;
    if (on && (t.c_lflag & (ISIG | IEXTEN)) != (ISIG | IEXTEN)) return 0;
    tcflag_t want = on ? (t.c_lflag | ICANON) : (t.c_lflag & ~(tcflag_t)ICANON);
    if (want == t.c_lflag) return 0;
    t.c_lflag = want;
    return tcsetattr(p->master_fd, TCSANOW, &t);
}

long bridge_pty_read(bridge_pty_t *p, void *buf, size_t len) {
    ssize_t n = read(p->master_fd, buf, len);
    if (n < 0) {
        // EIO on Linux when the slave side closes — treat as EOF.
        if (errno == EIO) return 0;
        // Non-blocking master: no data available right now (EAGAIN/EWOULDBLOCK).
        // Not an error, just nothing to read. Caller treats 0 == "skip"; PTY
        // death is detected separately via bridge_pty_reap.
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (long)n;
}

int bridge_pty_signal(bridge_pty_t *p, int sig) {
    static const int allowed[] = {
        SIGINT, SIGQUIT, SIGKILL, SIGTERM, SIGCONT, SIGSTOP, SIGTSTP, SIGWINCH
    };
    for (size_t i = 0; i < sizeof(allowed)/sizeof(allowed[0]); i++) {
        if (sig == allowed[i]) {
            return kill(p->child_pid, sig) == 0 ? 1 : 0;
        }
    }
    return 0;
}

static int decode_status(int status) {
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return -WTERMSIG(status);
    return 0;
}

int bridge_pty_reap(bridge_pty_t *p, int *code) {
    if (!p->alive) return 0;
    int status = 0;
    pid_t ret = waitpid(p->child_pid, &status, WNOHANG);
    if (ret > 0) {
        p->alive = 0;
        *code = decode_status(status);
        return 1;
    }
    return 0;
}

// Shells bridge_pty_close left running. The master close already hung them up
// (SIGHUP: bash runs its traps and HUPs its jobs, as before); the reaper SIGKILLs
// any still alive after PTY_ORPHAN_GRACE_MS. Unreaped, so their pids can't be
// reused while queued.
#define PTY_ORPHAN_GRACE_MS 1000
typedef struct { pid_t pid; long kill_at; } pty_orphan_t;
static pthread_mutex_t orphan_mu = PTHREAD_MUTEX_INITIALIZER;
static pty_orphan_t *g_orphans;
static size_t g_orphans_len, g_orphans_cap;

size_t bridge_pty_reap_orphans(int kill_now) {
    pthread_mutex_lock(&orphan_mu);
    long now = g_orphans_len ? mono_ms() : 0;
    size_t kept = 0;
    for (size_t i = 0; i < g_orphans_len; i++) {
        pty_orphan_t o = g_orphans[i];
        pid_t r;
        while ((r = waitpid(o.pid, NULL, WNOHANG)) < 0 && errno == EINTR) {}
        if (r != 0) continue;                      // reaped (or ECHILD)
        if (o.kill_at && (kill_now || now >= o.kill_at)) {
            kill(o.pid, SIGKILL);
            o.kill_at = 0;                         // killed: just wait for it
        }
        g_orphans[kept++] = o;
    }
    g_orphans_len = kept;
    pthread_mutex_unlock(&orphan_mu);
    return kept;
}

int bridge_pty_close(bridge_pty_t *p) {
    if (p->master_fd >= 0) {
        close(p->master_fd);
        p->master_fd = -1;
    }
    if (!p->alive) return 0;
    p->alive = 0;
    // Never a blocking waitpid: this runs on the bridge's only thread. A shell
    // that ignored the hangup (or was slow to die after SIGKILL on a loaded
    // Mac) froze the whole event loop in wait4 until the backend reaped the
    // socket as silent. An exited shell is reaped here; a live one is queued.
    int status = 0;
    pid_t r;
    while ((r = waitpid(p->child_pid, &status, WNOHANG)) < 0 && errno == EINTR) {}
    if (r != 0) return r > 0 ? decode_status(status) : 0;
    pthread_mutex_lock(&orphan_mu);
    if (g_orphans_len == g_orphans_cap) {
        size_t cap = g_orphans_cap ? g_orphans_cap * 2 : 16;
        pty_orphan_t *n = realloc(g_orphans, cap * sizeof *n);
        if (!n) { pthread_mutex_unlock(&orphan_mu); kill(p->child_pid, SIGKILL); return -SIGHUP; }  // OOM: zombie, never block
        g_orphans = n;
        g_orphans_cap = cap;
    }
    g_orphans[g_orphans_len++] = (pty_orphan_t){ p->child_pid, mono_ms() + PTY_ORPHAN_GRACE_MS };
    pthread_mutex_unlock(&orphan_mu);
    return -SIGHUP;
}

int bridge_pty_pollfd(const bridge_pty_t *p) {
    return p->master_fd;
}

#if defined(__linux__)
// Per-arch syscall numbers for read(2). Linux numbers are stable per-arch.
#if defined(__x86_64__)
#  define BRIDGE_SYS_READ 0
#elif defined(__aarch64__) || defined(__riscv)
#  define BRIDGE_SYS_READ 63
#elif defined(__i386__)
#  define BRIDGE_SYS_READ 3
#elif defined(__arm__)
#  define BRIDGE_SYS_READ 3
#else
#  define BRIDGE_SYS_READ -1   // unknown arch → syscall path disabled
#endif

// Readiness waits (poll/select/epoll family). A line-editing REPL (Python's
// readline: pselect6 on fd 0; node, ipython: epoll) sleeps HERE, never in a
// tty read(), so the authoritative check can't see it. Weak signal only: a
// build or download sleeps in the same calls, so the caller corroborates
// (prompt-shaped last line + OPAQUE_QUIET_MS silence).
static int sys_is_poll_wait(long nr) {
#if defined(__x86_64__)
    // poll, select, epoll_wait, pselect6, ppoll, epoll_pwait, epoll_pwait2
    return nr == 7 || nr == 23 || nr == 232 || nr == 270 || nr == 271 || nr == 281 || nr == 441;
#elif defined(__aarch64__) || defined(__riscv)
    // pselect6, ppoll, epoll_pwait, epoll_pwait2
    return nr == 72 || nr == 73 || nr == 22 || nr == 441;
#else
    (void)nr; return 0;
#endif
}

// Authoritative: read /proc/<pid>/syscall. Returns 1 iff the task is blocked
// inside read()/pread64()/readv() on an fd pointing at the controlling
// terminal — /dev/pts/* (normal stdin) or /dev/tty (sudo/ssh/getpass open
// the controlling terminal explicitly on a non-0 fd; the symlink resolves
// to literal "/dev/tty"). Caller already gates by tcgetpgrp on our master,
// so a /dev/tty hit here is always our pts. Format:
//   <num> <arg0> <arg1> <arg2> <arg3> <arg4> <arg5> <sp> <pc>
// "running" appears for non-sleeping tasks. Permission denied is normal for
// non-owned processes; caller falls back to wchan.
static int proc_syscall_is_tty_read(pid_t pid) {
    if (BRIDGE_SYS_READ < 0) return 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/syscall", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    if (strncmp(buf, "running", 7) == 0) return 0;
    long sysnum = -1;
    unsigned long arg0 = 0;
    if (sscanf(buf, "%ld %lx", &sysnum, &arg0) != 2) return 0;
    if (sysnum != BRIDGE_SYS_READ) return 0;
    // Resolve fd → path; accept /dev/pts/* or /dev/tty.
    snprintf(path, sizeof(path), "/proc/%d/fd/%lu", (int)pid, arg0);
    char target[64];
    ssize_t tn = readlink(path, target, sizeof(target) - 1);
    if (tn <= 0) return 0;
    target[tn] = '\0';
    return strncmp(target, "/dev/pts/", 9) == 0 || strcmp(target, "/dev/tty") == 0;
}

// Fallback: read /proc/<pid>/wchan and return 1 iff the task is parked in a
// tty read. The wchan symbol moved across kernel versions (older kernels:
// `n_tty_read`; some configs: `tty_read`; some 6.x configs inline the wait
// helper and report `wait_woken` — broader but ambiguous). syscall path is
// preferred; this just rescues kernels where /proc/<pid>/syscall is denied.
static int proc_wchan_is_tty_read(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/wchan", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char buf[64];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return (strstr(buf, "n_tty_read") != NULL) || (strstr(buf, "tty_read") != NULL);
}

// Fields 3-5 of /proc/<pid>/stat. World-readable even for setuid processes
// (unlike `syscall`/`wchan`/`fd/*` which are ptrace-gated). The `comm` field
// (#2) may contain spaces and parens, so parsing anchors on the last ')'.
// state: 'S' = sleeping interruptible (typical tty read), 'D' = uninterruptible
// (disk I/O), 'R' = running, 'Z'/'T'/'X' = zombie/stopped/dead.
typedef struct { pid_t pid, ppid, pgrp; char state; } proc_ent_t;

static int proc_stat(pid_t pid, proc_ent_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    char sb[512];
    ssize_t n = read(fd, sb, sizeof(sb) - 1);
    close(fd);
    if (n <= 0) return 0;
    sb[n] = '\0';
    char *rp = strrchr(sb, ')');
    if (!rp || rp[1] != ' ') return 0;
    int ppid, pgrp;
    if (sscanf(rp + 2, "%c %d %d", &out->state, &ppid, &pgrp) != 3) return 0;
    out->pid = pid; out->ppid = (pid_t)ppid; out->pgrp = (pid_t)pgrp;
    return 1;
}

static char proc_state(pid_t pid) {
    proc_ent_t e;
    return proc_stat(pid, &e) ? e.state : 0;
}

// Every process, from one /proc pass (an open+read per process: ~850 on a
// desktop). The probes of one loop tick share a pass (bridge_pty_probe_share):
// taken per session it made 16 idle background tasks keep the loop at 90% CPU,
// every RPC late. Only who is in which pgrp comes from here; whether a member
// is blocked is always read live.
static struct { proc_ent_t *v; int n, cap; int shared, fresh; } g_procs;

static int procs_scan(void) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    g_procs.n = 0;
    g_procs.fresh = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        if (g_procs.n == g_procs.cap) {
            int cap = g_procs.cap ? g_procs.cap * 2 : 1024;
            proc_ent_t *v = realloc(g_procs.v, (size_t)cap * sizeof *v);
            if (!v) { closedir(d); g_procs.n = 0; return 0; }   // never a partial table
            g_procs.v = v; g_procs.cap = cap;
        }
        if (proc_stat((pid_t)atoi(e->d_name), &g_procs.v[g_procs.n])) g_procs.n++;
    }
    closedir(d);
    g_procs.fresh = 1;
    return 1;
}

// The table to read: the pass's shared one if it was already taken, else a new scan.
static int procs_table(void) {
    return (g_procs.shared && g_procs.fresh) || procs_scan();
}

// Last-resort fallback for ptrace-opaque setuid processes (sudo, ssh, su,
// passwd, doas, …): /proc/<pid>/syscall returns EACCES and wchan returns
// "0", so the authoritative checks above can't decide. The caller has
// already proven this pid is the foreground pgrp on OUR pty (via
// tcgetpgrp), so a sleeping state plus an open syscall file we can't read
// (EACCES, distinguishing it from ENOENT for a dead pid) is the
// canonical sudo-password-prompt signature on Linux ≥ 4.x with
// Yama/ptrace_scope hardening. Conservative: only fires when we positively
// see EACCES, never when the proc is gone or running.
static int proc_is_opaque_sleeping(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/syscall", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { close(fd); return 0; }  // readable → caller already checked
    if (errno != EACCES) return 0;          // dead/missing — not our case
    // 'S' only: a prompt sleeps interruptibly. 'D' is disk/IO wait — a
    // root task grinding a package DB is not waiting for the user.
    return proc_state(pid) == 'S';
}

static void proc_wchan(pid_t pid, char *out, size_t cap);
// fd `n` of pid is a terminal (/dev/pts/* or /dev/tty).
static int proc_fd_is_tty(pid_t pid, int n) {
    char path[64], target[64];
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", (int)pid, n);
    ssize_t tn = readlink(path, target, sizeof(target) - 1);
    if (tn <= 0) return 0;
    target[tn] = '\0';
    return strncmp(target, "/dev/pts/", 9) == 0 || strcmp(target, "/dev/tty") == 0;
}

// Sleeping in a readiness wait (see sys_is_poll_wait): syscall number when
// /proc/<pid>/syscall is readable (we are an ancestor under ptrace_scope=1),
// else the wchan symbol. Returns 1 = weak candidate, never authoritative.
// A REPL prints its prompt to the terminal and waits on it: stdin AND stdout
// are the tty. A step of `make t >t.log` sleeping in poll() whose stdout goes
// to a file is asking nobody, whatever the last screen line looks like.
static int proc_is_poll_waiting(pid_t pid) {
    if (proc_state(pid) != 'S' || !proc_fd_is_tty(pid, 0) || !proc_fd_is_tty(pid, 1)) return 0;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/syscall", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        char buf[64];
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        long nr = -1;
        if (n > 0) { buf[n] = '\0'; if (sscanf(buf, "%ld", &nr) == 1) return sys_is_poll_wait(nr); }
    }
    char w[48];
    proc_wchan(pid, w, sizeof w);
    return strstr(w, "poll_schedule_timeout") || strstr(w, "do_select")
        || strstr(w, "do_sys_poll") || strstr(w, "ep_poll");
}

// Combined check: prefer syscall (authoritative), fall back to wchan symbol,
// then to the ptrace-opaque-sleeping heuristic for setuid children.
// Returns 1 for an authoritative tty-read, 2 for the opaque guess (the task
// is asleep on SOMETHING we cannot see — tty, socket, timer, wait() — so the
// caller must corroborate, e.g. with PTY silence), 0 otherwise.
static int proc_is_blocked_on_tty(pid_t pid) {
    if (proc_syscall_is_tty_read(pid) || proc_wchan_is_tty_read(pid)) return 1;
    if (proc_is_poll_waiting(pid)) return 2;
    return proc_is_opaque_sleeping(pid) ? 2 : 0;
}

// Raw kernel wait channel (/proc/<pid>/wchan), "" if unreadable/running.
static void proc_wchan(pid_t pid, char *out, size_t cap) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/wchan", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd >= 0 ? read(fd, out, cap - 1) : -1;
    if (fd >= 0) close(fd);
    if (n <= 0 || (n == 1 && out[0] == '0')) n = 0;
    out[n] = '\0';
}

// /proc/<pid>/cmdline with NULs turned into spaces. Returns length, 0 if none.
static size_t proc_cmdline(pid_t pid, char *out, size_t cap) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n <= 0) return 0;
    while (n > 0 && out[n - 1] == '\0') n--;   // trailing NUL(s)
    for (ssize_t i = 0; i < n; i++) if (out[i] == '\0') out[i] = ' ';
    out[n] = '\0';
    return (size_t)n;
}
#endif

#if defined(__APPLE__)
// True iff `pid` has any open fd whose vnode path is a pty slave (/dev/ttys*).
// Cheaper than enumerating every fd: we early-exit on first hit.
static int darwin_pid_has_tty_fd(pid_t pid) {
    int bufsize = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (bufsize <= 0) return 0;
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc((size_t)bufsize);
    if (!fds) return 0;
    int n = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, bufsize);
    int hit = 0;
    int count = (n > 0) ? n / (int)sizeof(struct proc_fdinfo) : 0;
    for (int i = 0; i < count; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_VNODE) continue;
        struct vnode_fdinfowithpath v;
        int r = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDVNODEPATHINFO,
                               &v, sizeof v);
        if (r != (int)sizeof v) continue;
        if (strncmp(v.pvip.vip_path, "/dev/ttys", 9) == 0) { hit = 1; break; }
    }
    free(fds);
    return hit;
}

// True iff `pid` has no thread currently on-CPU. Darwin exposes no
// per-syscall info: /proc/<pid>/syscall has no equivalent, and the wait
// channel (kinfo_proc.kp_eproc.e_wmesg, which would say "ttyin") comes back
// EMPTY on modern XNU — measured on macOS 26: a task blocked in a tty read,
// a plain `sleep`, and a `sleep` holding a pty fd are byte-identical in
// p_stat, p_flag, wmesg and pti_numrunning. So "not on-CPU + holds a pty fd"
// is all we can see, and that is true of every process merely waiting on the
// network or on a child — hence this is only ever a hint (probe result 2),
// never proof. See bridge_pty_probe_blocked.
static int darwin_pid_is_waiting(pid_t pid) {
    struct proc_taskallinfo ti;
    int r = proc_pidinfo(pid, PROC_PIDTASKALLINFO, 0, &ti, sizeof ti);
    if (r != (int)sizeof ti) return 0;
    return ti.ptinfo.pti_numrunning == 0;
}

static int darwin_is_blocked_on_tty(pid_t pid) {
    return darwin_pid_is_waiting(pid) && darwin_pid_has_tty_fd(pid);
}
#endif

void bridge_pty_probe_share(int on) {
#if defined(__linux__)
    g_procs.shared = on;
    g_procs.fresh = 0;
#else
    (void)on;
#endif
}

int bridge_pty_probe_blocked(const bridge_pty_t *p, int echo_baseline,
                             long *fg_pid, int *password_prompt) {
    if (fg_pid) *fg_pid = 0;
    if (password_prompt) *password_prompt = 0;
    if (!p || p->master_fd < 0 || !p->alive) return 0;

#if defined(__APPLE__)
    pid_t fg = tcgetpgrp(p->master_fd);
    if (fg <= 0) return 0;

    // Echo turned off under us (getpass/sudo/askpass) is the one authoritative
    // prompt signal Darwin gives, so it is checked FIRST and on its own: the
    // sleeping-task heuristic below is timing-dependent (a thread briefly on
    // CPU reads as "not blocked"), and gating the echo check behind it made
    // password prompts detected or missed at random.
    int echo_off = 0;
    if (echo_baseline) {
        struct termios t;
        echo_off = tcgetattr(p->master_fd, &t) == 0 && !(t.c_lflag & ECHO);
    }
    if (echo_off) {
        if (fg_pid) *fg_pid = fg;
        if (password_prompt) *password_prompt = 1;
        return 1;
    }

    pid_t blocked_pid = 0;
    if (darwin_is_blocked_on_tty(fg)) {
        blocked_pid = fg;
    } else {
        // Enumerate the foreground process group via libproc. Both calls
        // return a byte count (NOT a pid count).
        int bytes = proc_listpgrppids(fg, NULL, 0);
        if (bytes <= 0) return 0;
        pid_t *pids = (pid_t *)malloc((size_t)bytes);
        if (!pids) return 0;
        bytes = proc_listpgrppids(fg, pids, bytes);
        int count = (bytes > 0) ? bytes / (int)sizeof(pid_t) : 0;
        for (int i = 0; i < count; i++) {
            pid_t pid = pids[i];
            if (pid <= 0 || pid == fg) continue;
            if (darwin_is_blocked_on_tty(pid)) { blocked_pid = pid; break; }
        }
        free(pids);
        if (blocked_pid == 0) return 0;
    }
    if (fg_pid) *fg_pid = blocked_pid;

    // Echo is on, so this is merely "asleep holding a pty fd" — indistinguishable from a
    // download, a build or a wait() on a child. Hint only; the caller must
    // corroborate (see OPAQUE_QUIET_MS / prompt-shaped tail in main.c).
    return 2;
#elif defined(__linux__)
    // Foreground process *group* on our PTY. tcgetpgrp returns a pgid, NOT the
    // pid of the actual reader — for `sudo cmd`, the shell may be in wait()
    // while sudo (a child in the same fg pgrp) is the one parked in n_tty_read.
    // So we walk /proc and check every task with this pgrp.
    pid_t fg = tcgetpgrp(p->master_fd);
    if (fg <= 0) return 0;

    // Fast path: the pgrp leader is by far the most common reader (plain shell
    // builtins like `read`, simple `cmd` invocations). Check it first. An
    // opaque leader (2) is NOT final: `sudo -A` parks in wait() while its
    // askpass child does the real, visible tty read — keep scanning so an
    // authoritative 1 anywhere in the pgrp wins over the leader's guess.
    int how = proc_is_blocked_on_tty(fg);
    pid_t blocked_pid = how ? fg : 0;
    if (how != 1) {
        // Slow path: any other task of the `fg` pgrp that is parked in a tty
        // read. The pgrp members come from the /proc pass (see g_procs).
        if (!procs_table()) return 0;
        for (int i = 0; i < g_procs.n; i++) {
            pid_t pid = g_procs.v[i].pid;
            if (g_procs.v[i].pgrp != fg || pid == fg) continue;
            int h = proc_is_blocked_on_tty(pid);
            if (h == 1 || (h == 2 && how == 0)) { how = h; blocked_pid = pid; }
            if (how == 1) break;
        }
        if (blocked_pid == 0) return 0;
    }
    if (fg_pid) *fg_pid = blocked_pid;

    if (password_prompt && echo_baseline) {
        // ECHO off on the slave is the canonical password-prompt tell:
        // getpass(3), sudo, ssh, git credential all disable echo before read.
        // We only fire when echo went off RELATIVE to the session baseline —
        // RUN sessions spawn with echo off, so without this gate the flag
        // would be permanently true.
        struct termios t;
        if (tcgetattr(p->master_fd, &t) == 0 && !(t.c_lflag & ECHO)) {
            *password_prompt = 1;
        }
    }
    return how;
#else
    (void)p;
    return 0;
#endif
}

#if defined(__linux__)
typedef struct { char *out; size_t cap, u; } ptree_t;

static void ptree_emit(ptree_t *t, pid_t parent, int depth) {
    for (int i = 0; i < g_procs.n && t->u + 1 < t->cap; i++) {
        const proc_ent_t *pe = &g_procs.v[i];
        if (pe->ppid != parent) continue;
        char wchan[48]; proc_wchan(pe->pid, wchan, sizeof wchan);
        if (!wchan[0]) { wchan[0] = pe->state; wchan[1] = '\0'; }   // running: R/D/...
        char args[240];
        if (!proc_cmdline(pe->pid, args, sizeof args)) snprintf(args, sizeof args, "?");
        // "<indent>└ <cmdline>  <wchan>" — raw values, minimal chars.
        int w = snprintf(t->out + t->u, t->cap - t->u, "%*s%s%s  %s\n",
                         depth * 2, "", depth ? "\u2514 " : "", args, wchan);
        if (w < 0) return;
        t->u += (size_t)w < t->cap - t->u ? (size_t)w : t->cap - t->u - 1;
        if (depth < 16) ptree_emit(t, pe->pid, depth + 1);
    }
}
#endif

size_t bridge_pty_stdin_waiter(const bridge_pty_t *p, char *out, size_t cap) {
    if (!out || cap < 2) return 0;
    out[0] = '\0';
#if defined(__linux__)
    if (!p || p->child_pid <= 0) return 0;
    // Park-time only (never the hot path): the process table, then a forest
    // of everything under the RUN shell: raw cmdline +
    // raw wchan (state char when running). No interpretation — the reader of a prompt is not
    // always the leaf (tzdata: debconf's frontend reads the tty, its
    // tzdata.config child reads a pipe), and the model reads ps output fluently.
    if (!procs_table()) return 0;
    ptree_t t = { out, cap, 0 };
    ptree_emit(&t, p->child_pid, 0);
    if (t.u == 0) return 0;                               // shell has no children
    while (t.u > 0 && out[t.u - 1] == '\n') t.u--;       // trailing newline
    out[t.u] = '\0';
    return t.u;
#else
    (void)p;
    return 0;
#endif
}
