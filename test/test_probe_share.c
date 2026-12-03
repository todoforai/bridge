// The probes of one pass share a single /proc scan (bridge_pty_probe_share).
// Regression: every probed session took its own scan, so 16 idle background
// tasks × ~850 processes × 4 Hz kept the bridge loop at 90% CPU and every RPC
// through it late.
//
// Includes pty_posix.c to see the process table: a planted entry survives
// exactly as long as no scan happens. Linux only (the scan is /proc).
// Build+run: make test-probe-share
#include "../pty_posix.c"

#ifndef __linux__
int main(void) { printf("test-probe-share: skipped (linux only)\n"); return 0; }
#else
static int failures;
static void check(const char *what, int ok) {
    printf("%s [%s]\n", ok ? "ok  " : "FAIL", what);
    if (!ok) failures++;
}

static void msleep(int ms) { struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L }; nanosleep(&ts, NULL); }

// A reader the leader check cannot see: the pgrp leader waits on a child, and
// the child is the one parked in the tty read — the shape of every `sudo cmd`,
// and the one that needs the process table.
static void spawn_child_reader(bridge_pty_t *p) {
    if (bridge_pty_spawn(p, "/bin/sh", NULL, /*no_echo=*/1) != 0) { fprintf(stderr, "spawn failed\n"); exit(1); }
    const char *cmd = "sh -c 'sh -c \"read x\"; :'\n";
    bridge_pty_write_all(p, cmd, strlen(cmd));
}

static void plant(void)   { g_procs.v[0].pid = -1; g_procs.v[0].pgrp = -1; }
static int  planted(void) { return g_procs.v[0].pid == -1; }

int main(void) {
    bridge_pty_t a, b;
    spawn_child_reader(&a);
    spawn_child_reader(&b);
    msleep(500);

    long fa = 0, fb = 0; int pwd = 0;
    check("unshared: child reader found", bridge_pty_probe_blocked(&a, 0, &fa, &pwd) == 1);
    check("the reader is not the pgrp leader", fa > 0 && fa != (long)tcgetpgrp(a.master_fd));
    plant();
    check("unshared: still found", bridge_pty_probe_blocked(&a, 0, &fa, &pwd) == 1);
    check("unshared: every probe scans", !planted());

    bridge_pty_probe_share(1);
    check("shared: first probe finds its reader", bridge_pty_probe_blocked(&a, 0, &fa, &pwd) == 1);
    plant();
    check("shared: second session finds its own reader", bridge_pty_probe_blocked(&b, 0, &fb, &pwd) == 1 && fb != fa);
    check("shared: the second probe did not scan", planted());
    char tree[1024];
    check("shared: the park-frame tree names the reader", bridge_pty_stdin_waiter(&b, tree, sizeof tree) > 0 && strstr(tree, "read x"));
    check("shared: the tree did not scan either", planted());
    bridge_pty_probe_share(0);

    // The next pass starts from nothing, never from the last pass's table.
    bridge_pty_probe_share(1);
    check("next pass: reader found", bridge_pty_probe_blocked(&a, 0, &fa, &pwd) == 1);
    check("next pass: scanned anew", !planted());
    bridge_pty_probe_share(0);

    plant();
    check("after the pass: reader found", bridge_pty_probe_blocked(&b, 0, &fb, &pwd) == 1);
    check("after the pass: probes scan again", !planted());
    plant();
    check("after the pass: the tree scans too", bridge_pty_stdin_waiter(&a, tree, sizeof tree) > 0 && strstr(tree, "read x") && !planted());

    bridge_pty_signal(&a, 9); bridge_pty_close(&a);
    bridge_pty_signal(&b, 9); bridge_pty_close(&b);
    if (failures) { printf("test-probe-share: %d FAILED\n", failures); return 1; }
    printf("test-probe-share: all passed\n");
    return 0;
}
#endif
