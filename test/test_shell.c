// Exercise the real PTY and substitute candidate paths for Bash-less hosts.
#include "../pty_posix.c"
#include <assert.h>
#include <sys/stat.h>

static void run(const char *shell, const char *cmd) {
    bridge_pty_t p;
    assert(bridge_pty_spawn(&p, shell, NULL, 1) == 0);
    assert(bridge_pty_write_all(&p, cmd, strlen(cmd)) == 0);
    // Normal exit, not SIGHUP: let Bash finish saving any history first.
    int status;
    assert(waitpid(p.child_pid, &status, 0) == p.child_pid);
    close(p.master_fd);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(void) {
    alarm(10);
    unsetenv("BRIDGE_SHELL");
    const char *missing = "/dev/null/bash";
    assert(!strcmp(default_shell("/bin/echo", "/bin/sh"), "/bin/echo"));
    assert(!strcmp(default_shell(missing, "/bin/echo"), "/bin/echo"));
    const char *fallback = default_shell(missing, missing);
    assert(!strcmp(fallback, "/bin/sh"));
    run(fallback, "test \"$0\" = /bin/sh; exit $?\n");
    setenv("BRIDGE_SHELL", "/bin/sh", 1);
    assert(!strcmp(bridge_pty_resolve_shell(NULL), "/bin/sh"));
    assert(!strcmp(bridge_pty_resolve_shell("/bin/bash"), "/bin/bash"));
    run(NULL, "test \"$0\" = /bin/sh; exit $?\n");
    puts("ok: sh fallback and explicit override");

    unsetenv("BRIDGE_SHELL");
    const char *bash = access("/bin/bash", X_OK) == 0 ? "/bin/bash" : "/usr/bin/bash";
    if (access(bash, X_OK) != 0) { puts("skip: Bash not installed"); return 0; }
    assert(!strcmp(bridge_pty_resolve_shell(NULL), bash));
    char path[] = "/tmp/bridge-history-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    setenv("HISTFILE", path, 1);
    // Even before the RUN init (or with history re-enabled) don't touch the user's file.
    run(NULL, "set -o history\nread value <<< bridge_marker\n[[ $value == bridge_marker ]] && exit 0\nexit 1\n");
    struct stat st;
    assert(stat(path, &st) == 0 && st.st_size == 0);
    unlink(path);
    puts("ok: Bash syntax and no history saved on exit");
    return 0;
}
