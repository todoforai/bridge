// Local `run` (shell_relay.h): a client on the loopback relay runs a command through the RUN path and gets the
// same frames the backend would (raw PTY bytes: the reader collapses `\r`), down its socket. The backend sees none of them; the command ends with the socket.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include <assert.h>
#include <poll.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_cloud, g_cloud_done;
#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    g_cloud++;
    if (memmem(pt, pt_len, "\"step_done\"", 11)) g_cloud_done++;
    return 0;
}

static char g_in[4 * 1024 * 1024], g_out[1024 * 1024];
static size_t g_in_len, g_out_len;

static void pump(edge_t *e, int fd, int ms) {
    struct pollfd pfds[64]; size_t n = 0;
    shell_relay_fill_pfds(&e->shell, pfds, &n, 63);
    pfds[n].fd = fd; pfds[n].events = POLLIN; pfds[n].revents = 0;
    poll(pfds, (nfds_t)n + (fd >= 0), ms);
    shell_relay_service(&e->shell, pfds, 0, n);
    shell_relay_tick(&e->shell);
    service_sessions(e);
    if (fd >= 0 && g_in_len < sizeof g_in - 1) {
        ssize_t r = recv(fd, g_in + g_in_len, sizeof g_in - 1 - g_in_len, MSG_DONTWAIT);
        if (r > 0) { g_in_len += (size_t)r; g_in[g_in_len] = '\0'; }
    }
}

// Frames so far: the decoded output in g_out; returns the last line that has `"type":"<type>"`.
static const char *frame(const char *type) {
    char key[64]; snprintf(key, sizeof key, "\"type\":\"%s\"", type);
    const char *hit = NULL;
    g_out_len = 0;
    for (char *l = g_in, *nl; (nl = strchr(l, '\n')); l = nl + 1) {
        size_t len = (size_t)(nl - l);
        if (memmem(l, len, key, strlen(key))) hit = l;
        const char *d = NULL; size_t dl = 0;
        if (memmem(l, len, "\"type\":\"output\"", 15) && json_get_str(l, len, "data", &d, &dl))
            g_out_len += b64_decode(d, dl, (uint8_t *)g_out + g_out_len, sizeof g_out - 1 - g_out_len);
    }
    g_out[g_out_len] = '\0';
    return hit;
}

static int until(edge_t *e, int fd, const char *type, int ms) {
    for (int64_t end = monotonic_ms() + ms; monotonic_ms() < end; pump(e, fd, 10))
        if (frame(type)) return 1;
    return frame(type) != NULL;
}

static int dial(edge_t *e, const char *token) {
    char err[128];
    int fd = ws_tcp_connect("127.0.0.1", e->shell.port, 1000, err, sizeof err);
    assert(fd >= 0);
    char hdr[256];
    int n = snprintf(hdr, sizeof hdr, "{\"kind\":\"run\",\"token\":\"%s\"}\n", token);
    assert(send(fd, hdr, (size_t)n, 0) == n);
    g_in_len = 0; g_in[0] = '\0';
    return fd;
}

static void ask(int fd, const char *cmd, const char *extra) {
    char b64[4096], line[8192];
    size_t bl = b64_encode((const uint8_t *)cmd, strlen(cmd), b64, sizeof b64); b64[bl] = '\0';
    int n = snprintf(line, sizeof line, "{\"type\":\"run\",\"blockId\":\"local_1\",\"cmdB64\":\"%s\"%s}\n", b64, extra);
    assert(send(fd, line, (size_t)n, 0) == n);
}

static int active(edge_t *e) {
    int n = 0;
    for (int i = 0; i < g_max_sessions; i++) n += e->sessions[i].active != 0;
    return n;
}
static void idle(edge_t *e, int ms) { for (int64_t end = monotonic_ms() + ms; monotonic_ms() < end;) pump(e, -1, 10); }

#define CHECK(cond, ...) do { if (!(cond)) { fprintf(stderr, "  FAIL: " __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

// `serve`: the door alone, for a real agent to dial (prints its port).
int main(int argc, char **argv) {
    char home[] = "/tmp/localrun.XXXXXX";
    assert(mkdtemp(home));
    setenv("HOME", home, 1);
    g_max_sessions = 8;
    int fails = 0;
    edge_t *e = calloc(1, sizeof *e);
    e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions);
    e->noise.handshake_done = e->identity_sent = 1;
    snprintf(e->api_url, sizeof e->api_url, "http://test");
    snprintf(e->subagent_token, sizeof e->subagent_token, "dst_secret");
    shell_relay_init(&e->shell, adb_send_cb, adb_busy_cb, shell_ready_cb, e);
    e->shell.local = local_run_cb;
    assert(e->shell.port);
    if (argc > 1) {
        printf("%d\n", e->shell.port); fflush(stdout);
        for (;;) pump(e, -1, 10);
    }

    // 1. Only a shell of this bridge has the token.
    int fd = dial(e, "dst_wrong");
    for (int i = 0; i < 50 && !strchr(g_in, '\n'); i++) pump(e, fd, 10);
    CHECK(!strcmp(g_in, "error: not a shell of this bridge\n"), "[token] %s", g_in);
    close(fd);

    // 2. A command: started, output, exit code. Nothing goes to the backend.
    fd = dial(e, "dst_secret");
    ask(fd, "echo hi; exit 3", "");
    CHECK(until(e, fd, "step_done", 5000), "[run] no step_done: %s", g_in);
    const char *done = frame("step_done");
    long code = -1;
    CHECK(frame("run_started") && done && json_get_long(done, strlen(done), "exitCode", &code) && code == 3, "[run] code=%ld", code);
    CHECK(!strcmp(g_out, "hi\r\n"), "[run] output=%s", g_out);
    CHECK(g_cloud == 0, "[run] %d frames went to the backend", g_cloud);
    idle(e, 50);
    CHECK(active(e) == 0, "[run] %d sessions left", active(e));

    // 3. The same connection runs the next one; the bridge cuts a long output (head + notice + tail).
    g_in_len = 0; g_in[0] = '\0';
    ask(fd, "seq 1 20000", "");
    CHECK(until(e, fd, "step_done", 10000), "[cut] no step_done");
    done = frame("step_done");
    int cut = 0;
    CHECK(done && json_get_bool(done, strlen(done), "truncated", &cut) && cut, "[cut] not marked truncated");
    CHECK(g_out_len < 30000 && !strncmp(g_out, "1\r\n2\r\n", 6) && strstr(g_out, "20000") && strstr(g_out, "... [truncated "), "[cut] %zu bytes", g_out_len);

    // 4. Only plain one-shot runs.
    g_in_len = 0; g_in[0] = '\0';
    ask(fd, "sleep 30", ",\"background\":true");
    CHECK(until(e, fd, "error", 2000) && strstr(g_in, "UNSUPPORTED") && active(e) == 0, "[plain] %s", g_in);

    // 5. At its timeout the step parks; hanging up ends the command.
    g_in_len = 0; g_in[0] = '\0';
    ask(fd, "trap '' HUP; (trap '' HUP; exec sleep 30) & echo $!; wait", ",\"timeoutMs\":300");
    CHECK(until(e, fd, "step_awaiting_input", 5000) && strstr(frame("step_awaiting_input"), "\"reason\":\"timeout\""), "[park] %s", g_in);
    long pid = atol(g_out);
    CHECK(pid > 1 && kill((pid_t)pid, 0) == 0 && active(e) == 1, "[park] pid=%ld active=%d", pid, active(e));
    close(fd);
    idle(e, 300);
    CHECK(active(e) == 0 && kill((pid_t)pid, 0) != 0, "[hangup] active=%d alive=%d", active(e), kill((pid_t)pid, 0) == 0);
    CHECK(e->local_open == 0 && g_cloud == 0, "[hangup] open=%d cloud=%d", e->local_open, g_cloud);

    // 5b. It types into its own command only.
    fd = dial(e, "dst_secret");
    ask(fd, "read x; echo got=$x", "");
    CHECK(until(e, fd, "step_awaiting_input", 8000), "[input] never waited: %s", g_in);
    const char *st = frame("run_started"), *sid = NULL; size_t sl = 0;
    CHECK(st && json_get_str(st, strlen(st), "sessionId", &sid, &sl), "[input] no sessionId");
    char typed[256];
    int tn = snprintf(typed, sizeof typed, "{\"type\":\"input\",\"sessionId\":\"%.*s\",\"data\":\"aGkK\"}\n", (int)sl, sid);
    int other = dial(e, "dst_secret");
    assert(send(other, typed, (size_t)tn, 0) == tn);
    CHECK(until(e, other, "error", 2000) && strstr(g_in, "SESSION_NOT_FOUND"), "[input] foreign: %s", g_in);
    close(other);
    g_in_len = 0; g_in[0] = '\0';
    assert(send(fd, typed, (size_t)tn, 0) == tn);
    CHECK(until(e, fd, "step_done", 5000) && strstr(g_out, "got=hi"), "[input] out=%s", g_out);
    close(fd);
    idle(e, 50);

    // 6. A reconnect to the backend ends what the old link's token started.
    fd = dial(e, "dst_secret");
    ask(fd, "sleep 30", "");
    CHECK(until(e, fd, "run_started", 5000) && active(e) == 1, "[relink] not started");
    shell_relay_drop_streams(&e->shell, "bridge reconnected to the backend");
    CHECK(active(e) == 0 && e->local_open == 0, "[relink] active=%d open=%d", active(e), e->local_open);
    close(fd);

    // 7. The backend's own run is untouched, also while a local client is connected.
    fd = dial(e, "dst_secret");
    ask(fd, "sleep 0.2; echo local", "");
    const char *frame_json = "{\"type\":\"run\",\"blockId\":\"cloud_1\",\"cmdB64\":\"ZWNobyBjbG91ZA==\"}";
    idle(e, 20);
    handle_command(e, frame_json, strlen(frame_json));
    CHECK(until(e, fd, "step_done", 5000) && !strcmp(g_out, "local\r\n"), "[both] local output=%s", g_out);
    idle(e, 200);
    CHECK(g_cloud_done == 1 && !strstr(g_in, "cloud"), "[both] backend step_done=%d", g_cloud_done);
    close(fd);
    idle(e, 50);

    // A real backend TODO wrapper. The local child keeps the scoped token, never the owner's.
    const char *scoped = "dst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const char *parent = "{\"type\":\"run\",\"blockId\":\"parent\",\"cmdB64\":\"ZXhwb3J0IFRPRE9GT1JBSV9BUElfVE9LRU49ZHN0X2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE7CnNsZWVwIDE=\"}";
    handle_command(e, parent, strlen(parent));
    fd = dial(e, scoped);
    ask(fd, "test ${TODOFORAI_API_TOKEN#dst_a} != $TODOFORAI_API_TOKEN && echo scoped; echo $TODOFORAI_API_TOKEN", "");
    CHECK(until(e, fd, "step_done", 3000) && !strncmp(g_out,"scoped\r\n",8) && !strstr(g_out,scoped), "[scoped] child auth/redaction");
    idle(e, 1200);
    g_in_len = 0; g_in[0] = 0;
    ask(fd, "echo expired", "");
    CHECK(until(e,fd,"error",2000) && strstr(g_in,"EXPIRED"),"[expired] %s",g_in);
    close(fd);
    char scratch[80];
    owner_run_token(scratch,"export TODOFORAI_API_TOKEN=dst_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa TODOFORAI_USER_ID='actor';\ntrue");
    CHECK(!*scratch && !live_run_token(e,scoped),"[shared or expired]");

    printf(fails ? "FAILED: %d\n" : "local run: ok\n", fails);
    return fails != 0;
}
