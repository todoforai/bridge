// A step that settles while the bridge is re-linking (TCP + Noise handshake +
// auth of a reconnect) must still deliver its STEP_DONE once the link is up.
//
// Seen in production: a backend restart dropped the socket mid-RUN; the
// reconnect closed the run's tfa-music relay stream, the command exited at
// once, and the loop settled the step before the handshake finished.
// send_json dropped the STEP_DONE, run_finish closed the one-shot shell, and
// the agent waited out its whole api_call timeout (17 min) on a dead command.
// Includes main.c (Noise send shimmed, entry renamed). Run: make test-relink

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

static int test_capture(const char *json, size_t len);

#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main

static int g_step_done;
static long g_exit_code = -999;

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    return test_capture((const char *)pt, pt_len);
}

static int test_capture(const char *json, size_t len) {
    const char *type = NULL; size_t type_len = 0;
    if (!json_get_str(json, len, "type", &type, &type_len)) return 0;
    if (type_len == 9 && !memcmp(type, "step_done", 9)) {
        g_step_done++;
        if (!json_get_long(json, len, "exitCode", &g_exit_code)) g_exit_code = -999;
    }
    return 0;
}

static int active_sessions(edge_t *e) {
    int n = 0;
    for (int i = 0; i < g_max_sessions; i++) n += e->sessions[i].active != 0;
    return n;
}

// The main loop's session tick, for `ms`.
static void pump(edge_t *e, int ms) {
    for (int64_t end = monotonic_ms() + ms; monotonic_ms() < end; ) {
        struct pollfd pfd = { .fd = -1 };
        poll(&pfd, 0, 10);
        service_sessions_linked(e);
    }
}

static void link_now(edge_t *e) { e->noise.handshake_done = 1; e->auth_sent_ms = 1; e->auth_confirmed = 1; }

// One RUN that finishes during a reconnect. Phases: socket gone, then Noise
// up + auth sent but not yet confirmed — the step must stay held (active,
// nothing sent) through both — then auth confirmed: exactly one STEP_DONE,
// with the command's own exit code, and the one-shot shell released.
static int relink_case(const char *name, const char *frame) {
    g_step_done = 0; g_exit_code = -999;
    edge_t *e = calloc(1, sizeof *e);
    assert(e);
    e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions);
    assert(e->sessions);
    snprintf(e->api_url, sizeof e->api_url, "http://test");
    link_now(e);
    handle_command(e, frame, strlen(frame));
    pump(e, 50);
    assert(active_sessions(e) == 1 && g_step_done == 0);

    reset_connection_state(e);
    pump(e, 600);                       // the command exits 0.3s in
    e->noise.handshake_done = 1; e->auth_sent_ms = monotonic_ms();
    pump(e, 300);                       // auth in flight
    if (g_step_done != 0 || active_sessions(e) != 1) {
        fprintf(stderr, "FAIL [%s]: step settled before auth was confirmed (step_done=%d active=%d) — its STEP_DONE is lost\n",
                name, g_step_done, active_sessions(e));
        return 1;
    }
    e->auth_confirmed = 1;
    pump(e, 500);
    if (g_step_done != 1 || g_exit_code != 7 || active_sessions(e) != 0) {
        fprintf(stderr, "FAIL [%s]: after auth step_done=%d exit=%ld active=%d (want 1, 7, 0)\n",
                name, g_step_done, g_exit_code, active_sessions(e));
        return 1;
    }
    fprintf(stderr, "OK [%s]: STEP_DONE held across the re-link and delivered (exit 7)\n", name);
    return 0;
}

int main(void) {
    g_max_sessions = 4;
    int fails = 0;
    // `sleep 0.3; exit 7`
    fails += relink_case("plain",
        "{\"type\":\"run\",\"blockId\":\"run_1\",\"cmdB64\":\"c2xlZXAgMC4zOyBleGl0IDc=\",\"cwd\":\"/tmp\"}");
    // Finished in time, but its deadline (0.5s) passes before the link is up:
    // the buffered completion wins over the timeout.
    fails += relink_case("deadline passed while held",
        "{\"type\":\"run\",\"blockId\":\"run_2\",\"cmdB64\":\"c2xlZXAgMC4zOyBleGl0IDc=\",\"cwd\":\"/tmp\",\"timeoutMs\":500,\"noInput\":true}");
    return fails ? 1 : 0;
}
