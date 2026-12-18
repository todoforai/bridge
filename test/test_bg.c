// Background tasks (bg_task.h): `background` RUNs settle at once with
// STEP_BACKGROUND, log to <pid>.output, read <pid>.input, and report
// TASK_STATE / TASK_EXIT; `backgroundOnPark` converts a timed-out step in
// place; TASK_KILL ends a task that ignores nothing, TASK_LIST lists it.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include <assert.h>
#ifndef _WIN32
#include <poll.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_capture(const char *json, size_t len);

#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main

static int g_done, g_bg, g_exit, g_state_on, g_state_off, g_list;
static char g_err_code[64];
static size_t g_exit_len;
static long g_pid, g_exit_code; static int g_exit_null, g_killed, g_bg_awaiting;
static char g_out_path[512], g_in_path[512], g_output[65536], g_fg_out[8192], g_reason[32], g_list_json[8192], g_exit_json[65536], g_bg_json[4096];
static size_t g_fg_len;

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    return test_capture((const char *)pt, pt_len);
}

#define T(lit) (tl == sizeof lit - 1 && !memcmp(t, lit, tl))
static int test_capture(const char *json, size_t len) {
    const char *t = NULL; size_t tl = 0;
    if (!json_get_str(json, len, "type", &t, &tl)) return 0;
    size_t n;
    if (T("output")) {
        const char *d = NULL; size_t dl = 0;
        if (json_get_str(json, len, "data", &d, &dl) && g_fg_len + 1 < sizeof g_fg_out) {
            ssize_t dec = b64_decode(d, dl, (uint8_t *)g_fg_out + g_fg_len, sizeof g_fg_out - 1 - g_fg_len);
            if (dec > 0) { g_fg_len += (size_t)dec; g_fg_out[g_fg_len] = '\0'; }
        }
    }
    if (T("step_done")) g_done++;
    if (T("step_background")) {
        g_bg++;
        snprintf(g_bg_json, sizeof g_bg_json, "%.*s", (int)len, json);
        json_get_long(json, len, "pid", &g_pid);
        json_get_str_decoded(json, len, "outputPath", g_out_path, sizeof g_out_path, &n);
        json_get_str_decoded(json, len, "inputPath", g_in_path, sizeof g_in_path, &n);
        json_get_str_decoded(json, len, "reason", g_reason, sizeof g_reason, &n);
        json_get_bool(json, len, "awaitingInput", &g_bg_awaiting);
    }
    if (T("task_state")) {
        int on = 0; json_get_bool(json, len, "awaitingInput", &on);
        if (on) g_state_on++; else g_state_off++;
    }
    if (T("task_exit")) {
        g_exit++;
        snprintf(g_exit_json, sizeof g_exit_json, "%.*s", (int)len, json);
        g_exit_null = !json_get_long(json, len, "exitCode", &g_exit_code);
        json_get_bool(json, len, "killed", &g_killed);
        json_get_str_decoded(json, len, "output", g_output, sizeof g_output, &n);
        g_exit_len = len;
    }
    if (T("error")) json_get_str_decoded(json, len, "code", g_err_code, sizeof g_err_code, &n);
    if (T("task_list")) { g_list++; snprintf(g_list_json, sizeof g_list_json, "%.*s", (int)len, json); }
    return 0;
}

static void reset(void) {
    g_exit_json[0] = g_bg_json[0] = '\0';
    g_done = g_bg = g_exit = g_state_on = g_state_off = g_list = 0;
    g_pid = g_exit_code = 0; g_exit_null = g_killed = g_bg_awaiting = 0;
    g_out_path[0] = g_in_path[0] = g_output[0] = g_fg_out[0] = g_reason[0] = '\0';
    g_fg_len = 0;
}

static void send_run(edge_t *e, const char *cmd, const char *extra) {
    static int seq = 0;
    char b64[4096];
    size_t bl = b64_encode((const uint8_t *)cmd, strlen(cmd), b64, sizeof b64); b64[bl] = '\0';
    char frame[8192];
    int n = snprintf(frame, sizeof frame,
        "{\"type\":\"run\",\"blockId\":\"bg_%d\",\"cmdB64\":\"%s\"%s}", ++seq, b64, extra);
    handle_command(e, frame, (size_t)n);
}

static int active_sessions(edge_t *e) {
    int n = 0;
    for (int i = 0; i < g_max_sessions; i++) n += e->sessions[i].active != 0;
    return n;
}

static int pump_until(edge_t *e, int (*pred)(edge_t *), int ms) {
    int64_t end = monotonic_ms() + ms;
    while (monotonic_ms() < end) {
        if (pred(e)) return 1;
#ifdef _WIN32
        Sleep(10);
#else
        struct pollfd pfd = { .fd = -1 };
        poll(&pfd, 0, 10);
#endif
        service_sessions(e);
    }
    return pred(e);
}
static int exited(edge_t *e)   { (void)e; return g_exit > 0; }
static int bg_seen(edge_t *e)  { (void)e; return g_bg > 0; }
static int state_on(edge_t *e) { (void)e; return g_state_on > 0; }
static int no_active(edge_t *e) { return active_sessions(e) == 0; }
// The command itself is running (begin marker seen) — ^C before that would hit
// the shell's line reader, not the command.
static int started(edge_t *e) {
    for (int i = 0; i < g_max_sessions; i++)
        if (e->sessions[i].active && e->sessions[i].bg && !e->sessions[i].draining_begin) return 1;
    return 0;
}
static void settle(edge_t *e, int ms) { pump_until(e, started, 5000); int64_t end = monotonic_ms() + ms; while (monotonic_ms() < end) { pump_until(e, exited, 10); } }

static int file_has(const char *path, const char *needle) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    char buf[65536]; size_t n = fread(buf, 1, sizeof buf - 1, f); buf[n] = '\0';
    fclose(f);
    return strstr(buf, needle) != NULL;
}
static int exists(const char *p) { struct stat st; return stat(p, &st) == 0; }
static void append(const char *path, const char *s) {
    FILE *f = fopen(path, "ab"); assert(f); fputs(s, f); fclose(f);
}

static edge_t *mk_edge(void) {
    edge_t *e = calloc(1, sizeof *e);
    e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions);
    e->noise.handshake_done = 1;
    snprintf(e->api_url, sizeof e->api_url, "http://test");
    return e;
}

#define CHECK(cond, ...) do { if (!(cond)) { fprintf(stderr, "  FAIL: " __VA_ARGS__); fprintf(stderr, "\n"); fails++; } } while (0)

#ifndef _WIN32
// Real RUN → shell relay → agent. Only the remote backend is simulated.
static long stream;
static char answer[4096];
static int pipe_frame(void *ctx, const char *json, size_t len) {
    (void)ctx;
    const char *p, *b; size_t n, l;
    assert(json_get_obj(json, len, "payload", &p, &n));
    if (json_get_str(p, n, "b64", &b, &l)) {
        size_t used = strlen(answer);
        size_t got = b64_decode(b, l, answer + used, sizeof answer - used - 1);
        answer[used + got] = 0;
    } else if (strstr(json, "shell:open")) {
        assert(strstr(json, "\"token\":\"dst_bench\"") && strstr(json, "acp-test"));
        assert(json_get_long(p, n, "streamId", &stream));
    }
    return 0;
}
static double clock_ms(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return 1000. * t.tv_sec + t.tv_nsec / 1e6;
}
#define PIPE_RUN ",\"background\":true,\"todoId\":\"todo\",\"chatMessageId\":\"msg\",\"chatBlockId\":\"acp-test\""
static void spawn_probe(edge_t *e, int native, int deny) {
    reset(); stream = 0; answer[0] = 0;
    double start = clock_ms();
    const char *agent = getenv("SPAWN_CMD") ? getenv("SPAWN_CMD") : "tfa-agent lmstudio";  // any ACP agent on PATH
    char cmd[256], extra[512];
    snprintf(cmd, sizeof cmd, "export TODOFORAI_API_TOKEN=dst_bench;\ntfa-acp %s", agent);
    snprintf(extra, sizeof extra, PIPE_RUN "%s%s%s", native ? ",\"spawn\":{\"command\":\"" : "", native ? agent : "",
             native ? "\",\"token\":\"dst_bench\"}" : "");
    send_run(e, cmd, extra);
    assert(g_bg && (e->sessions[0].spawn_stream != 0) == native);
    int step = 0;
    char frame[512];
    while (clock_ms() - start < 3000 && !g_exit) {
        struct pollfd fds[SHELL_MAX_STREAMS+1]; size_t n = 0;
        shell_relay_fill_pfds(&e->shell, fds, &n, SHELL_MAX_STREAMS+1);
        poll(fds, n, 5);
        shell_relay_service(&e->shell, fds, 0, n);
        service_sessions(e);
        if (!stream) continue;
        if (!step || (step < 3 && strchr(answer, '\n'))) {
            int l = snprintf(frame, sizeof frame, "{\"streamId\":%ld%s}", stream, deny ? ",\"error\":\"denied\"" : "");
            if (deny || step == 2) {
                if (!deny) {
                    assert(strstr(answer, "sessionId"));
                    printf("%s %.3f\n", native ? "native" : "tfa-acp", clock_ms() - start);
                }
                shell_relay_on_close(&e->shell, frame, l); step = 3; continue;
            }
            if (!step) shell_relay_on_ready(&e->shell, frame, l);
            else assert(strstr(answer, "protocolVersion"));
            const char *rpc = step ? "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"session/new\",\"params\":{\"cwd\":\"/tmp\",\"mcpServers\":[]}}\n"
                                   : "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":1}}\n";
            char data[256]; size_t k = b64_encode((const uint8_t *)rpc, strlen(rpc), data, sizeof data);
            l = snprintf(frame, sizeof frame, "{\"streamId\":%ld,\"b64\":\"%.*s\"}", stream, (int)k, data);
            shell_relay_on_data(&e->shell, frame, l); answer[0] = 0; step++;
        }
    }
    assert(step == 3 && g_exit && !active_sessions(e) && !shell_relay_stream_count(&e->shell));
    assert(deny ? g_exit_code == 126 && file_has(g_out_path, "denied") : g_exit_code == 0);
}
#endif

int main(void) {
#ifdef _WIN32
    char home[MAX_PATH];
    snprintf(home, sizeof home, "%s\\bgtest-%lu", getenv("TEMP"), (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(home, NULL);
    _putenv_s("USERPROFILE", home);
#else
    char home[] = "/tmp/bgtest.XXXXXX";
    assert(mkdtemp(home));
    setenv("HOME", home, 1);
#endif
    g_max_sessions = 8;
    int fails = 0;
    edge_t *e = mk_edge();

#ifndef _WIN32
    if (getenv("SPAWN_BENCH")) {
        e->identity_sent = 1;
        shell_relay_init(&e->shell, pipe_frame, adb_busy_cb, shell_ready_cb, e);
        g_policy.active = g_policy.broken = 1;
        send_run(e, "false", PIPE_RUN ",\"spawn\":{\"command\":\"false\",\"token\":\"dst_bench\"}");
        assert(!strcmp(g_err_code, "POLICY_DENIED") && !active_sessions(e));
        memset(&g_policy, 0, sizeof g_policy);
        spawn_probe(e, 1, 1);
        for (int i = 0; i < atoi(getenv("SPAWN_BENCH")); i++) {
            spawn_probe(e, i % 2, 0);
            spawn_probe(e, 1 - i % 2, 0);
        }
        shell_relay_close_all(&e->shell);
        goto cleanup;
    }
#endif
    // 1. background: settles at once, logs, exits with code + tail, cleans up.
    reset();
    send_run(e, "echo start; sleep 0.4; echo end; exit 3", ",\"background\":true");
    CHECK(g_bg == 1 && g_done == 0, "[basic] step_background=%d step_done=%d", g_bg, g_done);
    CHECK(!strcmp(g_reason, "requested"), "[basic] reason=%s", g_reason);
    CHECK(g_pid > 0 && strstr(g_out_path, "/.todoforai/tasks/") && exists(g_in_path), "[basic] pid=%ld out=%s", g_pid, g_out_path);
    CHECK(pump_until(e, exited, 5000), "[basic] no task_exit");
    CHECK(!g_exit_null && g_exit_code == 3 && !g_killed, "[basic] exit=%ld null=%d killed=%d", g_exit_code, g_exit_null, g_killed);
    CHECK(strstr(g_output, "start") && strstr(g_output, "end") && !strstr(g_output, "__BRIDGE"), "[basic] output=%s", g_output);
    CHECK(file_has(g_out_path, "end") && !exists(g_in_path), "[basic] files: out has end=%d input exists=%d", file_has(g_out_path, "end"), exists(g_in_path));
    CHECK(pump_until(e, no_active, 3000), "[basic] one-shot session not freed");
    fprintf(stderr, "[basic] done\n");

    // 2. .input feeds the PTY; probe reports awaiting input as TASK_STATE.
    reset();
    send_run(e, "printf 'name? '; read -r x; echo got:$x", ",\"background\":true");
#ifndef _WIN32   // ConPTY has no blocked-on-stdin signal: no TASK_STATE there
    CHECK(pump_until(e, state_on, 3000), "[input] no task_state awaitingInput:true");
#endif
    // Another process appends (Windows: must not hit a sharing violation).
    char ap[700]; snprintf(ap, sizeof ap, "echo hello>> \"%s\"", g_in_path);
    CHECK(system(ap) == 0, "[input] external append failed");
    CHECK(pump_until(e, exited, 5000), "[input] no task_exit");
    CHECK(strstr(g_output, "got:hello") != NULL, "[input] output=%s", g_output);
#ifndef _WIN32
    CHECK(g_state_off >= 1, "[input] no task_state awaitingInput:false after input (off=%d)", g_state_off);
#endif
    pump_until(e, no_active, 3000);
    fprintf(stderr, "[input] done\n");

#ifndef _WIN32
    // 2b. A silent poll-sleeper behind a prompt-shaped line ("step: ") that wakes
    // on a timer between sleeps: one wait reported, not one per sleep; and the
    // line it waits behind rides TASK_LIST (for the UI), not TASK_STATE.
    reset();
    send_run(e, "printf 'step: '; python3 -c 'import select,time\nfor i in range(14):\n select.select([],[],[],0.7); t=time.time()\n while time.time()-t<0.4: pass'; echo ok",
             ",\"background\":true");
    CHECK(pump_until(e, state_on, 12000), "[flap] no task_state awaitingInput:true");
    char fl[64]; int fn = snprintf(fl, sizeof fl, "{\"type\":\"task_list\",\"requestId\":\"r0\"}");
    handle_command(e, fl, (size_t)fn);
    CHECK(strstr(g_list_json, "\"prompt\":\"step: \""), "[flap] task_list without the prompt: %s", g_list_json);
    CHECK(pump_until(e, exited, 20000), "[flap] no task_exit");
    CHECK(g_state_on == 1, "[flap] wait reported %d times for one silent line", g_state_on);
    pump_until(e, no_active, 3000);
    fprintf(stderr, "[flap] done\n");

    // 2c. The same sleeper with stdout to a file (`make t >t.log` in a loop):
    // nobody is asked, nothing is reported.
    reset();
    send_run(e, "printf 'step: '; python3 -c 'import select\nfor i in range(12): select.select([],[],[],1)' >/dev/null; echo ok",
             ",\"background\":true");
    CHECK(pump_until(e, exited, 20000), "[redirected] no task_exit");
    CHECK(g_state_on == 0, "[redirected] wait reported %d times for a redirected sleeper", g_state_on);
    pump_until(e, no_active, 3000);
    fprintf(stderr, "[redirected] done\n");
#endif

    // 3. backgroundOnPark: the deadline converts the step in place.
    // Foreground output goes to STEP_OUTPUT only; TASK_EXIT sends only the
    // continuation from the handoff offset on, while .output holds the whole log.
    reset();
    send_run(e, "echo before; sleep 0.8; echo after", ",\"backgroundOnPark\":true,\"timeoutMs\":350");
    CHECK(pump_until(e, bg_seen, 2000), "[park] no step_background");
    CHECK(!strcmp(g_reason, "timeout") && g_done == 0, "[park] reason=%s done=%d", g_reason, g_done);
    CHECK(strstr(g_fg_out, "before") != NULL, "[park] foreground missed pre-handoff output: %s", g_fg_out);
    CHECK(pump_until(e, exited, 3000), "[park] no task_exit");
    CHECK(g_exit_code == 0 && strstr(g_output, "after") && !strstr(g_output, "before"),
          "[park] exit=%ld output should be continuation only: %s", g_exit_code, g_output);
    // The file is the whole log: what ran before the handoff too.
    CHECK(file_has(g_out_path, "before") && file_has(g_out_path, "after"), "[park] file lacks pre-handoff output");
    pump_until(e, no_active, 3000);
    // Nothing printed after handoff → empty TASK_EXIT.output (no replay of foreground).
    reset();
    send_run(e, "echo only_before; sleep 0.6", ",\"backgroundOnPark\":true,\"timeoutMs\":300");
    CHECK(pump_until(e, bg_seen, 2000) && strstr(g_fg_out, "only_before"), "[park-quiet] fg=%s", g_fg_out);
    CHECK(pump_until(e, exited, 3000) && g_exit_code == 0 && g_output[0] == '\0',
          "[park-quiet] expected empty continuation, got: %s", g_output);
    CHECK(file_has(g_out_path, "only_before"), "[park-quiet] file lacks pre-handoff output");
    pump_until(e, no_active, 3000);
    fprintf(stderr, "[park] done\n");

    // 4. noInput + backgroundOnPark still becomes a task (not a timed-out settle).
    reset();
    send_run(e, "sleep 0.6; echo late", ",\"backgroundOnPark\":true,\"noInput\":true,\"timeoutMs\":200");
    CHECK(pump_until(e, bg_seen, 2000) && g_done == 0, "[noinput] bg=%d done=%d", g_bg, g_done);
    CHECK(pump_until(e, exited, 3000) && strstr(g_output, "late"), "[noinput] output=%s", g_output);
    pump_until(e, no_active, 3000);

    // 5. TASK_LIST + TASK_KILL (^C ends sleep).
    reset();
    send_run(e, "sleep 30", ",\"background\":true,\"chatMessageId\":\"m-1\",\"chatBlockId\":\"b-1\"");
    settle(e, 300);
    char f[256]; int n = snprintf(f, sizeof f, "{\"type\":\"task_list\",\"requestId\":\"r1\"}");
    handle_command(e, f, (size_t)n);
    char want[48]; snprintf(want, sizeof want, "\"pid\":%ld", g_pid);
    CHECK(g_list == 1 && strstr(g_list_json, want), "[kill] task_list=%s", g_list_json);
    // A stale or malformed startedAt (pid reused by a later task) must not kill this one.
    const char *sa = strstr(g_list_json, "\"startedAt\":");
    long long started = sa ? strtoll(sa + 12, NULL, 10) : 0;
    CHECK(started > 0xFFFFFFFFLL, "[kill] startedAt not epoch ms: %lld", started);
    const char *bad[] = { "1", "\"x\"", "null", "%lld.5", "%llde1", "99999999999999999999999" };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        char v[64]; snprintf(v, sizeof v, bad[i], started);
        g_err_code[0] = 0;
        n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld,\"startedAt\":%s,\"requestId\":\"k%zu\"}", g_pid, v, i);
        handle_command(e, f, (size_t)n);
        CHECK(!strcmp(g_err_code, "TASK_NOT_FOUND"), "[kill] startedAt=%s: error=%s", v, g_err_code);
    }
    CHECK(!pump_until(e, exited, 500), "[kill] stale startedAt killed the task");
    n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld,\"startedAt\":%lld}", g_pid, started);
    handle_command(e, f, (size_t)n);
    CHECK(pump_until(e, exited, BG_KILL_GRACE_MS - 500), "[kill] no task_exit after ^C (escalation would be 3 s)");
    CHECK(g_killed, "[kill] killed flag missing");
    CHECK(strstr(g_bg_json, "\"chatMessageId\":\"m-1\",\"chatBlockId\":\"b-1\"") &&
          strstr(g_list_json, "\"chatMessageId\":\"m-1\",\"chatBlockId\":\"b-1\"") &&
          strstr(g_exit_json, "\"chatBlockId\":\"b-1\""), "[kill] chat pair bg=%s list=%s exit=%s", g_bg_json, g_list_json, g_exit_json);
    pump_until(e, no_active, 3000);

    // 6. TASK_KILL escalates when ^C is ignored.
    reset();
    send_run(e, "trap '' INT; sleep 30", ",\"background\":true");
    settle(e, 300);  // let the trap install
    n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld}", g_pid);
    handle_command(e, f, (size_t)n);
    CHECK(pump_until(e, exited, BG_KILL_GRACE_MS + 2000), "[kill9] no task_exit after escalation");
    CHECK(g_killed, "[kill9] killed flag");
    CHECK(!strstr(g_exit_json, "chatBlockId"), "[kill9] chat pair leaked from previous run: %s", g_exit_json);
    CHECK(pump_until(e, no_active, 3000), "[kill9] session not freed");

    // 6b. ^C-immune child under a ^C-immune shell: escalation kills the group,
    //     no orphan keeps running.
    reset();
    send_run(e, "trap '' INT; (trap '' INT HUP; sleep 31; echo orphan) ; echo shell-after", ",\"background\":true");
    settle(e, 300);
    n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld}", g_pid);
    handle_command(e, f, (size_t)n);
    CHECK(pump_until(e, exited, BG_KILL_GRACE_MS + 2000), "[tree] no task_exit");
    pump_until(e, no_active, 3000);
#ifndef _WIN32   // Windows: TerminateJobObject owns the tree
    FILE *pg = popen("pgrep -fx 'sleep 31' | wc -l", "r");
    int left = -1; if (pg) { if (fscanf(pg, "%d", &left) != 1) left = -1; pclose(pg); }
    CHECK(left == 0, "[tree] %d 'sleep 31' survivors", left);
#endif

    // 6c. Input written before the task reads stdin is delivered later, intact.
    reset();
    send_run(e, "sleep 0.5; read -r a; read -r b; echo got:$a:$b", ",\"background\":true");
    append(g_in_path, "one\ntwo\n");
    CHECK(pump_until(e, exited, 4000) && strstr(g_output, "got:one:two"), "[early-input] output=%s", g_output);
    pump_until(e, no_active, 3000);

    // 6d. `| tail -N` is not cut for a background run: the file is the whole log.
    reset();
    send_run(e, "seq 1 50 | tail -2", ",\"background\":true");
    CHECK(pump_until(e, exited, 3000) && file_has(g_out_path, "49") && !strstr(g_output, "\n1\n") && !file_has(g_out_path, "\n10\n"),
          "[tail] pipeline not literal: %s", g_output);
    pump_until(e, no_active, 3000);

    // 6h. The exit's output is the log through the RUN's output policy.
    reset();
    send_run(e, "seq 1 50; head -c 2500 /dev/zero | tr '\\0' x; echo", ",\"background\":true");
    CHECK(pump_until(e, exited, 3000) && strstr(g_output, "1\r\n2\r\n") && strstr(g_output, "\n50\r\n") && strstr(g_output, " ...[+500 chars]"),
          "[policy] safe: len=%zu", strlen(g_output));
    pump_until(e, no_active, 3000);
    reset();
    send_run(e, "head -c 2500 /dev/zero | tr '\\0' x; echo", ",\"background\":true,\"output\":\"full\"");
    CHECK(pump_until(e, exited, 3000) && !strstr(g_output, "...[+") && strlen(g_output) >= 2500, "[policy] full: len=%zu", strlen(g_output));
    pump_until(e, no_active, 3000);
    reset();
    send_run(e, "seq 1 100000", ",\"background\":true");
    CHECK(pump_until(e, exited, 5000) && strstr(g_output, "1\r\n2\r\n") && strstr(g_output, "[truncated ") && strstr(g_output, "100000"),
          "[policy] safe head+tail: len=%zu", strlen(g_output));
    pump_until(e, no_active, 3000);
    // Bigger than one frame (and 6×-escaped control bytes): cut in the middle, still sent.
    reset();
    send_run(e, "seq 1 40000", ",\"background\":true,\"output\":\"full\"");
    CHECK(pump_until(e, exited, 5000) && strstr(g_output, "cut to fit the exit frame") && strstr(g_output, "\n40000") && g_exit_len < BG_EXIT_FRAME,
          "[policy] frame fit: frame=%zu", g_exit_len);
    pump_until(e, no_active, 3000);
    reset();
    send_run(e, "head -c 100000 /dev/zero | tr '\\0' '\\001'; echo END", ",\"background\":true,\"output\":\"full\"");
    CHECK(pump_until(e, exited, 5000) && strstr(g_output, "END") && g_exit_len < BG_EXIT_FRAME, "[policy] escaped fit: frame=%zu", g_exit_len);
    pump_until(e, no_active, 3000);

    // 6e. Native python: TASK_KILL's ^C ends it without escalation.
    reset();
    send_run(e, "py=$(command -v python || command -v python3) || exit 77; \"$py\" -c 'import time; print(\"up\", flush=True); time.sleep(30)'", ",\"background\":true");
    settle(e, 1500);
    if (!g_exit) {
        n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld}", g_pid);
        handle_command(e, f, (size_t)n);
        CHECK(pump_until(e, exited, BG_KILL_GRACE_MS - 500), "[python] ^C did not end python (escalation would be 3 s)");
        // 130 = ^C, not the escalation's 9. The traceback text itself may land
        // after the result line: SIGINT also kills the wrapper subshell, which
        // can report before python finishes printing (wrapper-wide race).
        CHECK(g_exit_code == 130 && strstr(g_output, "up"), "[python] exit=%ld output=%s", g_exit_code, g_output);
    } else fprintf(stderr, "[python] skipped (exit %ld)\n", g_exit_code);
    pump_until(e, no_active, 3000);

    // 6f. Persistent sessions cannot host tasks (pid would be reused).
    reset();
    {
        int errs0 = 0;
        char fr[512];
        int fn = snprintf(fr, sizeof fr, "{\"type\":\"run\",\"blockId\":\"p1\",\"cmdB64\":\"ZWNobyBo\",\"sessionId\":\"00000000-0000-4000-8000-000000000000\",\"background\":true}");
        handle_command(e, fr, (size_t)fn);
        (void)errs0;
        CHECK(g_bg == 0 && active_sessions(e) == 0, "[persistent] background on a sessionId was accepted");
    }

    // 6g. Probe handoff reports awaitingInput in STEP_BACKGROUND itself.
#ifndef _WIN32
    reset();
    send_run(e, "printf 'Continue? '; read -r x; echo ok", ",\"backgroundOnPark\":true");
    CHECK(pump_until(e, bg_seen, 3000) && !strcmp(g_reason, "probe") && g_bg_awaiting, "[probe] reason=%s awaiting=%d", g_reason, g_bg_awaiting);
    n = snprintf(f, sizeof f, "{\"type\":\"task_kill\",\"pid\":%ld}", g_pid);
    handle_command(e, f, (size_t)n);
    pump_until(e, exited, 2000);
    pump_until(e, no_active, 3000);
#endif

    // 7. Plain foreground runs are untouched.
    reset();
    send_run(e, "echo fg", "");
    pump_until(e, no_active, 3000);
    CHECK(g_done == 1 && g_bg == 0 && g_exit == 0, "[fg] done=%d bg=%d exit=%d", g_done, g_bg, g_exit);

#ifndef _WIN32
cleanup: ;
    char cmd[600]; snprintf(cmd, sizeof cmd, "rm -rf %s", home); (void)!system(cmd);
#endif
    fprintf(stderr, fails ? "test-bg: %d FAILED\n" : "test-bg: all passed\n", fails);
    return fails ? 1 : 0;
}
