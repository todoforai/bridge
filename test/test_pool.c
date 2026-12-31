// Pre-warmed PTY pool (pty_pool.c): a one-shot RUN adopts a ready spare,
// its cwd is honoured via the `cd` prefix, exit codes flow through, the pool
// refills, a dead spare is reaped, and adopted shells are torn down at
// STEP_DONE exactly like cold ones. Includes main.c like test_initdrain.
// Run: make test-pool

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include <assert.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int test_capture(const char *json, size_t len);

#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main

static int  g_step_done, g_last_code, g_errors;
static char g_out[1 << 16]; static size_t g_out_len;

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    return test_capture((const char *)pt, pt_len);
}

static int test_capture(const char *json, size_t len) {
    const char *type = NULL; size_t type_len = 0;
    if (!json_get_str(json, len, "type", &type, &type_len)) return 0;
    if (type_len == 9 && !memcmp(type, "step_done", 9)) {
        g_step_done++;
        long c = -1; json_get_long(json, len, "exitCode", &c);
        g_last_code = (int)c;
        return 0;
    }
    if (type_len == 5 && !memcmp(type, "error", 5)) { g_errors++; return 0; }
    if (!(type_len == 6 && !memcmp(type, "output", 6))) return 0;
    const char *data = NULL; size_t data_len = 0;
    assert(json_get_str(json, len, "data", &data, &data_len));
    g_out_len += b64_decode(data, data_len, g_out + g_out_len, sizeof g_out - g_out_len);
    return 0;
}

static void send_run(edge_t *e, const char *cmd, const char *cwd) {
    static int seq = 0;
    char b64[4096];
    size_t bl = b64_encode((const uint8_t *)cmd, strlen(cmd), b64, sizeof b64);
    b64[bl] = '\0';
    char frame[8192];
    int n = snprintf(frame, sizeof frame,
        "{\"type\":\"run\",\"blockId\":\"run_%d\",\"cmdB64\":\"%s\",\"cwd\":\"%s\"}", ++seq, b64, cwd);
    assert(n > 0 && (size_t)n < sizeof frame);
    g_out_len = 0; g_out[0] = '\0';
    handle_command(e, frame, (size_t)n);
}

static int active_sessions(edge_t *e) {
    int n = 0;
    for (int i = 0; i < g_max_sessions; i++) n += e->sessions[i].active != 0;
    return n;
}
static int no_active(edge_t *e) { return active_sessions(e) == 0; }
static int pool_ready(edge_t *e) { (void)e; return pty_pool_ready_count() > 0; }
static int pool_full(edge_t *e) { (void)e; int n = pty_pool_target(); return n && pty_pool_ready_count() == n; }

static int pool_idle(edge_t *e) { (void)e; return !pty_pool_target(); }
static int never(edge_t *e) { (void)e; return 0; }

static int pump_until(edge_t *e, int (*pred)(edge_t *), int ms) {
    int64_t end = monotonic_ms() + ms;
    while (monotonic_ms() < end) {
        if (pred(e)) return 1;
        struct pollfd pfd = { .fd = -1 };
        poll(&pfd, 0, 5);
        service_sessions(e);
    }
    return pred(e);
}

// One RUN to completion: raises the pool target.
static void warm(edge_t *e) {
    send_run(e, "true", "/tmp");
    assert(pump_until(e, no_active, 5000));
    g_step_done = 0;
}

static int child_count(void) {
    char cmd[128];
    snprintf(cmd, sizeof cmd, "pgrep -P %d | wc -l", (int)getpid());
    FILE *f = popen(cmd, "r"); assert(f);
    int n = -1;
    if (fscanf(f, "%d", &n) != 1) n = -1;
    pclose(f);
    return n;
}

static edge_t *mk_edge(void) {
    edge_t *e = calloc(1, sizeof *e); assert(e);
    e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions); assert(e->sessions);
    e->noise.handshake_done = 1;
    snprintf(e->api_url, sizeof e->api_url, "http://test");
    return e;
}

#define CHECK(cond, ...) do { if (!(cond)) { fprintf(stderr, "FAIL: " __VA_ARGS__); fputc('\n', stderr); fails++; } \
                              else { fprintf(stderr, "ok: " __VA_ARGS__); fputc('\n', stderr); } } while (0)

int main(void) {
    g_max_sessions = 16;
    int fails = 0;
    edge_t *e = mk_edge();
    int base_children = child_count();
    char init_line[BRIDGE_PTY_INIT_CAP];
    size_t in_n = build_init_line(init_line, sizeof init_line);
    unsetenv("BRIDGE_SPARES");
    pty_pool_init(DEFAULT_SHELL, init_line, in_n);
    pump_until(e, never, 1200);
    CHECK(!pty_pool_target() && child_count() == base_children, "no spares before the first RUN");
    warm(e);
    CHECK(pty_pool_target() == 10 && pump_until(e, pool_full, 4000), "first RUN fills to 10");
    CHECK(child_count() == base_children + 10, "exactly 10 spares alive");
    for (int i = 0; i < 11; i++) send_run(e, "read token; echo finished", "/tmp");
    CHECK(active_sessions(e) == 11, "11 simultaneous sessions without queuing");
    CHECK(pump_until(e, pool_full, 4000) && active_sessions(e) == 11, "refilled while RUNs still live");
    for (int i = 0; i < 11; i++) {
        session_t *s = &e->sessions[i];
        assert(s->active && s->one_shot);
        for (int j = 0; j < i; j++) assert(strcmp(e->sessions[j].session_id, s->session_id));
        assert(bridge_pty_write_all(&s->pty, "ok\n", 3) == 0);
    }
    CHECK(pump_until(e, no_active, 5000) && g_step_done == 11, "all 11 one-shots torn down");
    CHECK(pump_until(e, pool_idle, PTY_POOL_IDLE_MS + 1000), "pool goes idle");
    pump_until(e, never, 1500);
    CHECK(!pty_pool_ready_count() && child_count() == base_children, "idle pool drops to 0 and stays there");
    warm(e);
    CHECK(pump_until(e, pool_full, 4000) && pty_pool_ready_count() == 10, "RUN after idle refills to 10");
    pty_pool_shutdown();
    setenv("BRIDGE_SPARES", "0", 1);
    pty_pool_init(DEFAULT_SHELL, init_line, in_n);
    warm(e);
    pump_until(e, never, 300);
    CHECK(!pty_pool_target() && child_count() == base_children, "BRIDGE_SPARES=0: RUN leaves no spares");
    setenv("BRIDGE_SPARES", "3", 1);
    pty_pool_init(DEFAULT_SHELL, init_line, in_n);
    warm(e);
    CHECK(pump_until(e, pool_full, 3000) && child_count() == base_children + 3, "BRIDGE_SPARES=3: fills to 3");
    pump_until(e, never, PTY_POOL_IDLE_MS * 3 / 5);
    warm(e);
    pump_until(e, never, PTY_POOL_IDLE_MS * 3 / 5);
    CHECK(pump_until(e, pool_full, 1000), "a later RUN extends the warm window");
    pty_pool_shutdown();
    setenv("BRIDGE_SPARES", "2", 1);
    pty_pool_init(DEFAULT_SHELL, init_line, in_n);
    warm(e);
    CHECK(pump_until(e, pool_full, 3000) && pty_pool_ready_count() == 2, "pool filled to 2 (ready=%d)", pty_pool_ready_count());
    CHECK(child_count() == base_children + 2, "2 spare shells alive (children=%d base=%d)", child_count(), base_children);

    // Adopt: cwd honoured via cd prefix (quote in path exercised), exit code flows.
    char dir[] = "/tmp/pool_it's_XXXXXX";
    assert(mkdtemp(dir));
    // JSON-escape not needed: no quotes/backslashes JSON cares about… except the
    // apostrophe, which is fine in JSON. Good — it stresses the shell quoting.
    // A skipped init leaves history enabled in an interactive Bash spare.
    send_run(e, "if [ -n \"$BASH_VERSION\" ] && shopt -qo history; then exit 8; fi; pwd; exit 7", dir);
    CHECK(pump_until(e, no_active, 5000) && g_step_done == 1, "adopted run finished (done=%d)", g_step_done);
    CHECK(strstr(g_out, dir) != NULL, "adopted run pwd == cwd (out=%.*s)", (int)g_out_len, g_out);
    CHECK(g_last_code == 7, "adopted run exit code 7 (got %d)", g_last_code);

    // Refill.
    CHECK(pump_until(e, pool_full, 3000), "pool refilled (ready=%d)", pty_pool_ready_count());
    CHECK(child_count() == base_children + 2, "adopted shell torn down at STEP_DONE, spares back (children=%d)", child_count());

    // Burst: 3 runs at once, only 2 spares → third goes cold; all complete.
    g_step_done = 0;
    send_run(e, "echo a", "/tmp");
    send_run(e, "echo b", "/tmp");
    send_run(e, "echo c", "/tmp");
    CHECK(pump_until(e, no_active, 5000) && g_step_done == 3, "burst of 3 completed (done=%d)", g_step_done);

    // Vanished cwd after validation isn't testable without a race; instead,
    // the `cd || exit 1` path itself: adopt with a cwd the shell can't enter.
    // (stat() passes for a dir with no +x bit for a non-root user.)
    if (geteuid() != 0) {
        char nox[] = "/tmp/pool_nox_XXXXXX";
        assert(mkdtemp(nox));
        chmod(nox, 0600);
        pump_until(e, pool_ready, 3000);
        g_step_done = 0; g_last_code = 0;
        send_run(e, "echo should-not-run", nox);
        CHECK(pump_until(e, no_active, 5000) && g_step_done == 1 && g_last_code != 0,
              "unenterable cwd → STEP_DONE code!=0 (done=%d code=%d)", g_step_done, g_last_code);
        CHECK(strstr(g_out, "should-not-run") == NULL, "command did not run in wrong cwd");
        chmod(nox, 0700); rmdir(nox);
    }

    // Dead spare is reaped and replaced.
    pump_until(e, pool_full, 3000);
    {
        char cmd[128];
        snprintf(cmd, sizeof cmd, "pkill -9 -P %d -x sh; pkill -9 -P %d -x zsh; pkill -9 -P %d -x bash",
                 (int)getpid(), (int)getpid(), (int)getpid());
        (void)system(cmd);
        int64_t t = monotonic_ms();
        while (monotonic_ms() - t < 200) { struct pollfd p = { .fd = -1 }; poll(&p, 0, 5); }
        CHECK(pump_until(e, pool_full, 3000), "pool recovered after spares were killed (ready=%d)", pty_pool_ready_count());
        g_step_done = 0;
        send_run(e, "echo alive", "/tmp");
        CHECK(pump_until(e, no_active, 5000) && g_step_done == 1 && strstr(g_out, "alive"), "run after recovery ok");
    }

    // Shutdown leaves no children.
    pty_pool_shutdown();
    { int64_t t = monotonic_ms(); while (bridge_pty_reap_orphans(0) > 0 && monotonic_ms() - t < 2000) { struct pollfd p = { .fd = -1 }; poll(&p, 0, 5); } }
    CHECK(child_count() == base_children, "shutdown reaps all spares (children=%d base=%d)", child_count(), base_children);
    CHECK(g_errors == 0, "no ERROR frames (%d)", g_errors);

    // A shell that exits before the marker must not trigger a 10-process storm.
    // Fail twice, then become a normal shell without restarting the bridge.
    char probe[] = "/tmp/pool-probe-XXXXXX";
    int fd = mkstemp(probe); assert(fd >= 0);
    FILE *script = fdopen(fd, "w"); assert(script);
    fputs("#!/bin/sh\necho x >> \"$0.log\"\n"
          "[ $(wc -l < \"$0.log\") -ge 3 ] || exit 1\nexec /bin/sh\n", script);
    assert(!fclose(script) && !chmod(probe, 0700));
    char log[128]; snprintf(log, sizeof log, "%s.log", probe);
    setenv("BRIDGE_SPARES", "3", 1);
    int64_t start = monotonic_ms();
    pty_pool_init(probe, init_line, in_n);
    send_run(e, "true", "/tmp");
    CHECK(!pump_until(e, pool_ready, 500), "bad shell does not fill the pool");
    struct stat stats;
    CHECK(!stat(log, &stats) && stats.st_size == 2, "only one initial probe");
    send_run(e, "echo cold-during-backoff", "/tmp");
    CHECK(pump_until(e, no_active, 1000) && strstr(g_out, "cold-during-backoff"), "cold RUN not blocked by retry");
    CHECK(pump_until(e, pool_full, 6000) && monotonic_ms() - start >= 2990,
          "1s + 2s backoff then automatic recovery");
    pty_pool_shutdown();
    unlink(log); unlink(probe);

    rmdir(dir);
    free(e->sessions); free(e);
    if (fails) fprintf(stderr, "\n%d check(s) failed\n", fails);
    else       fprintf(stderr, "\nall pool tests passed\n");
    return fails ? 1 : 0;
}
