// bridge_pty_close must never block or sleep on the event loop.
//
// The bridge is single-threaded; a blocking waitpid() in bridge_pty_close froze
// it in wait4 until the backend reaped the socket (silent >= 90 s). Here the
// shell `exec`s a sleep that ignores SIGHUP, so closing the master alone never
// ends it: the old close hung forever (alarm() turns that into a failure).
//
// Build/run: make test-pty-close

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "pty.h"

static int fails;
#define CHECK(cond, ...) do { if (!(cond)) { fails++; fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); } \
                              else { printf("ok: " __VA_ARGS__); putchar('\n'); } } while (0)

static long now_ms(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void on_alarm(int sig) {
    (void)sig;
    static const char m[] = "FAIL: bridge_pty_close blocked (event loop would freeze)\n";
    (void)!write(2, m, sizeof m - 1);
    _exit(1);
}

static int spawn_with(bridge_pty_t *p, const char *line) {
    if (bridge_pty_spawn(p, "/bin/sh", NULL, /*no_echo=*/1) != 0) return -1;
    if (bridge_pty_write_all(p, line, strlen(line)) != 0) return -1;
    usleep(200 * 1000);
    return 0;
}

int main(void) {
    signal(SIGALRM, on_alarm);

    // 1) HUP-ignoring child, no prior SIGKILL (init-line / RUN-fail / pool paths).
    {
        bridge_pty_t p;
        CHECK(spawn_with(&p, "trap '' HUP; exec sleep 60\n") == 0, "spawn HUP-ignoring sleeper");
        pid_t pid = p.child_pid;
        alarm(5);
        long t0 = now_ms();
        int code = bridge_pty_close(&p);
        long dt = now_ms() - t0;
        alarm(0);
        CHECK(dt < 20, "close returned in %ld ms (zero-latency)", dt);
        CHECK(code == -SIGHUP, "close reports hung-up/queued (got %d)", code);
        CHECK(kill(pid, 0) == 0, "child gets its grace before SIGKILL");
        CHECK(!p.alive && p.master_fd < 0, "handle marked closed");
        long t1 = now_ms();
        while (bridge_pty_reap_orphans(0) > 0 && now_ms() - t1 < 3000) usleep(5 * 1000);
        CHECK(bridge_pty_reap_orphans(0) == 0, "orphan list drained");
        CHECK(kill(pid, 0) != 0 && errno == ESRCH, "child gone, no zombie left");
    }

    // 2) Already-exited shell: reaped on the first WNOHANG, real exit code back, nothing queued.
    {
        bridge_pty_t p;
        CHECK(spawn_with(&p, "exit 42\n") == 0, "spawn exiting shell");
        alarm(5);
        long t0 = now_ms();
        int code = bridge_pty_close(&p);
        long dt = now_ms() - t0;
        alarm(0);
        CHECK(dt < 20, "already-dead close returned in %ld ms", dt);
        CHECK(code == 42, "already-dead close returns exit code 42 (got %d)", code);
        CHECK(bridge_pty_reap_orphans(0) == 0, "nothing queued for already-dead child");
    }

    // 3) run_finish path: SIGKILL first, then close — zero latency, no zombie.
    {
        bridge_pty_t p;
        CHECK(spawn_with(&p, "exec sleep 60\n") == 0, "spawn sleeper");
        pid_t pid = p.child_pid;
        bridge_pty_signal(&p, 9);
        alarm(5);
        long t0 = now_ms();
        bridge_pty_close(&p);
        long dt = now_ms() - t0;
        alarm(0);
        CHECK(dt < 20, "SIGKILL+close returned in %ld ms", dt);
        long t1 = now_ms();
        while (bridge_pty_reap_orphans(0) > 0 && now_ms() - t1 < 3000) usleep(5 * 1000);
        CHECK(bridge_pty_reap_orphans(0) == 0, "orphan list drained");
        CHECK(kill(pid, 0) != 0 && errno == ESRCH, "SIGKILLed child gone");
    }

    // 4) Teardown: kill_now SIGKILLs a queued child without waiting out the grace.
    {
        bridge_pty_t p;
        CHECK(spawn_with(&p, "trap '' HUP; exec sleep 60\n") == 0, "spawn sleeper for kill_now");
        pid_t pid = p.child_pid;
        bridge_pty_close(&p);
        bridge_pty_reap_orphans(1);
        long t1 = now_ms();
        while (bridge_pty_reap_orphans(0) > 0 && now_ms() - t1 < 500) usleep(5 * 1000);
        CHECK(bridge_pty_reap_orphans(0) == 0 && kill(pid, 0) != 0, "kill_now ends it within %ld ms", now_ms() - t1);
    }

    // 5) Closing twice is a no-op.
    {
        bridge_pty_t p;
        CHECK(spawn_with(&p, "exit 0\n") == 0, "spawn for double close");
        bridge_pty_close(&p);
        CHECK(bridge_pty_close(&p) == 0, "second close is a no-op");
    }

    printf(fails ? "\n%d check(s) FAILED\n" : "\nall checks passed\n", fails);
    return fails ? 1 : 0;
}
