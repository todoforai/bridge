#ifndef BRIDGE_PTY_H
#define BRIDGE_PTY_H

#include <stddef.h>
#include <stdint.h>
#ifndef _WIN32
#  include <sys/types.h>
#endif

// Shared by cold and pre-warmed shells; stay below macOS MAX_CANON (1024).
#define BRIDGE_PTY_INIT_CAP 512

typedef struct {
#ifdef _WIN32
    // ConPTY backend (see pty_win.c). Opaque void* so callers don't pull
    // windows.h. h_in_write = stdin pipe to child; h_out_read = stdout pipe
    // from child; h_pcon = pseudo-console handle; h_process = child process;
    // h_job = job object grouping the shell + all its descendants so that
    // TerminateJobObject / closing the handle nukes the whole tree.
    void          *h_process;
    void          *h_pcon;
    void          *h_in_write;
    void          *h_out_read;
    void          *h_job;
    unsigned long  pid;
#else
    int    master_fd;
    pid_t  child_pid;
#endif
    int    alive;
} bridge_pty_t;

#ifndef _WIN32
// Run after cwd, environment and the same policy jail as a shell. Must exec or exit.
int bridge_pty_spawn_child(bridge_pty_t *p, const char *cwd, int keep_fd, void (*child)(void *), void *ctx);
#endif

// Resolve the shell for both spawn paths and device identity. NULL selects
// $BRIDGE_SHELL, then /bin/bash → /usr/bin/bash → /bin/sh on POSIX.
// Windows:
// $BRIDGE_SHELL → Git for Windows bash.exe/sh.exe → PATH bash.exe/sh.exe
// (never the System32 WSL stub) → provisioned busybox → cmd.exe. Returns a
// static buffer. Used by identity reporting and the RUN cmd.exe pre-check so
// all three always agree.
const char *bridge_pty_resolve_shell(const char *shell);
#ifdef _WIN32
int bridge_pty_is_cmd(const char *sh);
#endif

// Spawn `shell` in a new PTY. `cwd` may be NULL. If `no_echo`, the slave
// terminal starts with ECHO/ECHOE/ECHOK cleared (used by RUN to keep wrapper
// command lines off the output stream — sentinel scanning relies on this).
// Returns 0 on success, -1 on failure.
int bridge_pty_spawn(bridge_pty_t *p, const char *shell, const char *cwd, int no_echo);

// Run `cmd` (shell text) fully DETACHED: no PTY, no job object / process
// group tie to the bridge, stdio → /dev/null, cwd as given (may be NULL).
// For long-lived helpers that must outlive the RUN that started them (an
// OAuth loopback-callback server). Nothing the bridge does later (one-shot
// teardown, TerminateJobObject, ClosePseudoConsole's CTRL_CLOSE_EVENT,
// SIGHUP on the pgrp) reaches it. The child is not tracked (callers find it
// by its own command line, e.g. pgrep). Returns 0 once it is launched, -1 on
// failure (errno set).
int bridge_pty_spawn_detached(const char *shell, const char *cmd, const char *cwd);

#ifdef _WIN32
// `<bridge> __detach PROG [ARGS…]` entry (argv past "__detach"): launch PROG
// outside our job/console, inheriting cwd, env and file/pipe std handles,
// exit at once. Backs the nohup/setsid shim the RUN wrapper defines.
int bridge_pty_detach_main(int argc, char **argv);
#endif

void bridge_pty_resize(bridge_pty_t *p, uint16_t rows, uint16_t cols);

// Write all bytes. Returns 0 on success, -1 on error.
int bridge_pty_write_all(bridge_pty_t *p, const void *buf, size_t len);

// Write user keystrokes (INPUT frames) — what a human would type. POSIX: same
// as write_all (the line discipline's ICRNL/ICANON handle Enter). Windows:
// ConPTY has no line discipline and native console programs (python REPL)
// only take '\r' as Enter, so '\r\n' and a lone '\n' become '\r'.
int bridge_pty_write_input(bridge_pty_t *p, const void *buf, size_t len);

// write_input that never waits: returns how many of `buf`'s bytes were taken
// (0 = PTY input queue full, retry later), -1 on error. POSIX: one
// non-blocking write. Windows: the blocking write_input INPUT frames already
// use (conhost drains the pipe; a wedged conhost would stall the loop — an
// accepted, pre-existing risk). A "\r\n" split across two calls types two
// Enters there.
long bridge_pty_write_input_nb(bridge_pty_t *p, const void *buf, size_t len);

// SIGKILL the shell and everything it started: POSIX kills the terminal's
// foreground process group and the shell's own group (job-control jobs
// started with `&` in other groups are not reached); Windows terminates the
// job object. Returns 1 if anything was signalled.
int bridge_pty_kill_tree(bridge_pty_t *p);

// Canonical (line-assembly) mode on/off on the slave. On from spawn; each RUN
// re-enables it before typing, in case a previous command left it off, so INPUT gets ^D / erase.
// No-op on Windows (ConPTY has no line discipline). Returns 0 on success.
int bridge_pty_set_canon(bridge_pty_t *p, int on);

// Read available bytes. Returns >=0 on success, -1 on error.
long bridge_pty_read(bridge_pty_t *p, void *buf, size_t len);

// Send signal if whitelisted. Returns 1 if sent, 0 otherwise.
int bridge_pty_signal(bridge_pty_t *p, int sig);

// Non-blocking reap. Returns 1 + sets *code if child exited; 0 otherwise.
// `code` is exit status (>=0) or -signal (<0).
int bridge_pty_reap(bridge_pty_t *p, int *code);

// Close PTY (hangs the shell up) and reap the child WITHOUT blocking: a child
// still running is queued for bridge_pty_reap_orphans. Returns exit/signal
// code (see reap), or -SIGHUP when the child was queued.
int bridge_pty_close(bridge_pty_t *p);

// Reap children queued by bridge_pty_close; call every main-loop tick.
// SIGKILLs those alive past a short grace (or all, if kill_now). Returns how
// many are still pending. No-op on Windows.
size_t bridge_pty_reap_orphans(int kill_now);

// Master fd, suitable for poll()/select(). POSIX-only.
int bridge_pty_pollfd(const bridge_pty_t *p);

// Probe whether any task in the PTY's foreground process group is parked in
// a tty read — i.e. blocked waiting for stdin. Linux uses /proc, macOS uses
// libproc (/dev/ttys* fd + sleeping thread heuristic). Other platforms: 0.
//
//   echo_baseline     baseline of (c_lflag & ECHO) bool at session creation;
//                     password_prompt fires only on transitions from that.
//                     RUN sessions spawn with ECHO off (no_echo=1) so pass 0;
//                     EXEC and other interactive sessions pass 1.
//   *fg_pid           ← actual blocked pid when blocked (may be a child of
//                     the pgrp leader, e.g. sudo/ssh)
//   *password_prompt  ← 1 iff slave ECHO is off AND echo_baseline was on
//                     (i.e. the user command turned echo off — getpass/sudo)
//
// Returns 1 if blocked-on-tty-read, 0 otherwise. 2 means "asleep, but we
// cannot see on WHAT" — a password prompt looks the same as a download
// waiting on a socket. Treat 2 as a hint needing corroboration (PTY silence,
// prompt-shaped output tail), never as proof. Linux returns 2 for a
// ptrace-opaque setuid child (sudo/ssh/su); macOS returns 2 for every
// blocked task except an echo-off transition (the one signal XNU does give),
// because it exposes no wait channel at all — see darwin_pid_is_waiting.
// fg_pid is a process id (signed, large enough for any platform's pid).
int bridge_pty_probe_blocked(const bridge_pty_t *p, int echo_baseline,
                             long *fg_pid, int *password_prompt);

// Probing many PTYs in one pass: between share(1) and share(0) the probes
// (and bridge_pty_stdin_waiter) reuse a single process-table scan, taken by
// the first that needs one, instead of one each. Outside such a pass every
// call scans afresh.
// Linux only; a no-op elsewhere.
void bridge_pty_probe_share(int on);

// Raw process tree under the shell for the park frame, one line per process:
// "<indent>└ <cmdline>  <wchan>" (state char instead of wchan when running). When a prompt was
// redirected away (`apt-get ... >/dev/null` → tzdata debconf) the agent sees
// no output at all; this is the only clue left. Park-time only.
// Writes NUL-terminated text into `out`; returns its length, 0 if the shell
// has no children. Linux only (/proc); other platforms return 0.
size_t bridge_pty_stdin_waiter(const bridge_pty_t *p, char *out, size_t cap);

#endif
