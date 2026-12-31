// RUN command bytes reach the shell exactly as sent (POSIX).
//
// Typed into the PTY, the line discipline rewrote a command (a heredoc's CRLF
// arrived as LF LF, `\x03` killed the step, `\x04` vanished) and an
// unterminated quote hung the step until its timeout; a 700 KB command froze
// the bridge for seconds. Every RUN is now sourced from staged files (RUN
// staging in main.c). Each case feeds a real RUN frame through handle_command
// and reads the result back from the shell — on dash and on bash.
//
// Includes main.c (Noise send shimmed, entry renamed). Build+run: make test-run-bytes
// Windows (ConPTY + Git Bash): make test-run-bytes-win, run the .exe there.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char g_out[512 * 1024];
static size_t g_out_len;
static int  g_done, g_code;
static char g_error[256];
static char g_staged[1024];  // staged base path of the last RUN ("" = none)
static int  g_unlink_staged;  // test hook: delete the staged command file before the shell reads it

#ifdef __linux__
#include <fcntl.h>
#include <errno.h>
// Only redirect this test process's staging writes, never fill the host disk.
static const char *full_suffix;
static int deny_stage;
static int test_open(const char *path, int flags, ...) {
    if (full_suffix && strstr(path, "/tfa-run-") && strstr(path, full_suffix)) {
        if (deny_stage) { errno = EACCES; return -1; }
        return open("/dev/full", O_WRONLY | O_CLOEXEC);
    }
    return open(path, flags, 0600);
}
#define open test_open
#endif
static int test_capture(const char *json, size_t len);
#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main
#undef open

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    return test_capture((const char *)pt, pt_len);
}

static int test_capture(const char *json, size_t len) {
    const char *type = NULL; size_t type_len = 0;
    if (!json_get_str(json, len, "type", &type, &type_len)) return 0;
    if (type_len == 9 && memcmp(type, "step_done", 9) == 0) {
        long c = -1; json_get_long(json, len, "exitCode", &c);
        g_code = (int)c; g_done = 1; return 0;
    }
    if (type_len == 5 && memcmp(type, "error", 5) == 0) {
        const char *c = NULL; size_t c_len = 0;
        if (json_get_str(json, len, "code", &c, &c_len) && c_len < sizeof g_error) {
            memcpy(g_error, c, c_len); g_error[c_len] = '\0';
        }
        return 0;
    }
    if (!(type_len == 6 && memcmp(type, "output", 6) == 0)) return 0;
    const char *data = NULL; size_t data_len = 0;
    assert(json_get_str(json, len, "data", &data, &data_len));
    g_out_len += b64_decode(data, data_len, g_out + g_out_len, sizeof g_out - g_out_len);
    return 0;
}

static const char *TEST_SID = "00000000-0000-4000-8000-000000000000";

// One RUN of `cmd` (cmd_len raw bytes) on the persistent session; pumps the
// loop until step_done or ~10 s. Returns 1 when the step settled.
static int run_cmd_mode(edge_t *e, const char *cmd, size_t cmd_len, const char *mode) {
    static char b64[BRIDGE_MAX_RECV_FRAME], frame[BRIDGE_MAX_RECV_FRAME + 1];
    size_t bn = b64_encode((const uint8_t *)cmd, cmd_len, b64, sizeof b64);
    assert(bn > 0 || cmd_len == 0);
    b64[bn] = '\0';
    int fn = snprintf(frame, sizeof frame,
        "{\"type\":\"run\",\"sessionId\":\"%s\",\"blockId\":\"rpc-1\",\"cmdB64\":\"%s\","
        "\"timeoutMs\":10000,\"output\":\"%s\"}", TEST_SID, b64, mode);
    assert(fn > 0 && (size_t)fn <= BRIDGE_MAX_RECV_FRAME);   // fits the advertised maxFrame
    g_out_len = 0; g_done = 0; g_code = -1; g_error[0] = '\0';
    assert(handle_command(e, frame, (size_t)fn) == 0);
    session_t *s = find_session(e, TEST_SID, strlen(TEST_SID));
    assert(s);
    snprintf(g_staged, sizeof g_staged, "%s", s->wrapper_path);   // live while the step runs
    if (g_unlink_staged && g_staged[0]) {
        char f[1100]; snprintf(f, sizeof f, "%s.cmd", g_staged); unlink(f);
    }
    for (int i = 0; i < 500 && !g_done && s->state == SESS_RUNNING; i++) {
#ifdef _WIN32
        Sleep(20);
#else
        struct pollfd pfd = { .fd = bridge_pty_pollfd(&s->pty), .events = POLLIN };
        poll(&pfd, 1, 20);
#endif
        service_sessions(e);
    }
    g_out[g_out_len] = '\0';
    return g_done;
}

static int run_cmd(edge_t *e, const char *cmd, size_t cmd_len) { return run_cmd_mode(e, cmd, cmd_len, "raw"); }

static int g_fails;
static const char *g_shell;

static void check(const char *label, int ok) {
    printf("%s [%-9s] %s\n", ok ? "ok  " : "FAIL", g_shell, label);
    if (!ok) {
        g_fails++;
        fprintf(stderr, "  code=%d error=[%s] out(%zu)=", g_code, g_error, g_out_len);
        for (size_t i = 0; i < g_out_len && i < 400; i++) {
            unsigned char c = (unsigned char)g_out[i];
            if (c >= 32 && c < 127) fputc(c, stderr); else fprintf(stderr, "\\x%02x", c);
        }
        fputc('\n', stderr);
    }
}

static int has(const char *needle) { return memmem(g_out, g_out_len, needle, strlen(needle)) != NULL; }

#define RUN(lit) run_cmd(e, lit, sizeof(lit) - 1)

static void suite(edge_t *e) {
    // od -An -tx1, spaces dropped (macOS pads columns): the bytes the command received, as hex.
#ifndef _WIN32   // Git Bash's bash drops CR before LF in any script it reads
    check("heredoc keeps CRLF",
          RUN("od -An -tx1 <<'E' | tr -d ' \\n'\na\r\nb\nE") && g_code == 0 && has("610d0a620a"));
#endif
    check("heredoc keeps ^C ^D DEL ^U ^W (no signal, no EOF)",
          RUN("od -An -tx1 <<'E' | tr -d ' \\n'\n\x03\x04\x7f\x15\x17\nE") && g_code == 0 && has("03047f15170a"));
    check("quotes, backslash, percent, $ and UTF-8 pass through",
          RUN("printf '%s\\n' \"it's \\\\ 100% $((6*7)) ő\"") && g_code == 0 && has("it's \\ 100% 42 \xc5\x91"));
    check("command starting with '-' is not an option",
          RUN("-definitely-not-a-cmd 2>/dev/null; echo rc=$?") && has("rc=127"));
#ifndef _WIN32   // ConPTY wraps output at 80 columns: the hex and line-cap checks are POSIX-only
    // Every byte 0x01-0xff inside a quoted heredoc, compared as hex.
    {
        char cmd[400], want[1100]; size_t n = 0, w = 0;
        n += (size_t)sprintf(cmd, "od -An -v -tx1 <<'E' | tr -d ' \\n'\n");
        for (int b = 1; b < 256; b++) { cmd[n++] = (char)b; w += (size_t)sprintf(want + w, "%02x", b); }
        n += (size_t)sprintf(cmd + n, "\nE");
        w += (size_t)sprintf(want + w, "0a");
        check("all bytes 0x01-0xff round-trip", run_cmd(e, cmd, n) && g_code == 0 && has(want));
    }
#endif
    check("exit code survives", RUN("echo x; exit 7") && g_code == 7 && has("x"));
    check("set -e stops at the failure", RUN("set -e; false; echo NOT") && g_code == 1 && !has("NOT"));
    check("functions and case", RUN("f(){ case $1 in a) echo hit;; esac; }; f a") && has("hit"));
    check("multi-line script with trailing newlines", RUN("echo one\necho two\n\n\n") && has("one") && has("two"));
    check("unterminated quote fails fast instead of hanging",
          RUN("echo 'unterminated") && g_code != 0 && g_code != -1);
    check("empty command", RUN("") && g_code == 0);

    // ~48 KB of commands with UTF-8 on every line: ~4x on the wire.
    static char big[64 * 1024]; size_t n = 0;
    for (int i = 0; i < 1000; i++) n += (size_t)sprintf(big + n, ": %04d padding padding ő\n", i);
    n += (size_t)sprintf(big + n, "echo big-done");
    check("48 KB command with UTF-8", run_cmd(e, big, n) && g_code == 0 && has("big-done"));

    // 700 KB command: a frame past the old 64 KiB cap (a 78 KB RUN was refused
    // in prod), ~930 KB as base64 — just under maxFrame.
    {
        static char huge[720 * 1024]; size_t h = 0;
        while (h < 700 * 1024) h += (size_t)sprintf(huge + h, ": %06zu padding padding padding ő\n", h);
        h += (size_t)sprintf(huge + h, "echo huge-done");
        check("700 KB command (frame > 64 KiB)", run_cmd(e, huge, h) && g_code == 0 && has("huge-done"));
        char f[1100], w[1100];
        snprintf(f, sizeof f, "%s.cmd", g_staged); snprintf(w, sizeof w, "%s.sh", g_staged);
        check("staged files removed at step end",
              g_staged[0] && access(f, F_OK) != 0 && access(w, F_OK) != 0);
#ifndef _WIN32
        check("staged under /tmp/todoforai-<uid>/", !strncmp(g_staged, "/tmp/todoforai-", 15));
        struct stat st;
        char dir[64]; snprintf(dir, sizeof dir, "/tmp/todoforai-%lu", (unsigned long)getuid());
        check("staging dir is 0700 and ours",
              stat(dir, &st) == 0 && (st.st_mode & 0777) == 0700 && st.st_uid == getuid());
#endif
    }

    check("short command staged too", RUN("echo tiny") && has("tiny") && g_staged[0]);

#ifdef __linux__
    full_suffix = ".cmd";
    check("ENOSPC: fileless recovery, quoting and status",
          RUN("printf '%s' \"it's ok\"; exit 7") && !g_staged[0] && has("it's ok") && g_code == 7);
    check("ENOSPC: malformed input stays inside step",
          RUN("echo 'unfinished") && g_code != 0);
    check("ENOSPC: next command still works", RUN("df -h / | head -1; echo recovered") && has("recovered"));
    check("ENOSPC: large payload refused", !run_cmd(e, big, 5000) && !strcmp(g_error, "STAGE_FAILED"));
    deny_stage = 1;
    check("permission errors do not bypass staging", !RUN("echo wrong") && !strcmp(g_error, "STAGE_FAILED"));
    deny_stage = 0;
    full_suffix = ".sh";
    check("wrapper ENOSPC: execute once", RUN("printf exactly-once") && !strcmp(g_out, "exactly-once"));
    full_suffix = NULL;
    check("normal staging resumes", RUN("echo restored") && has("restored") && g_staged[0]);
#endif
    // A staged file that vanished before the shell read it: a failure, not a silent 0.
    {
        g_unlink_staged = 1;
        int ok = RUN("echo SHOULD-NOT-RUN");
        g_unlink_staged = 0;
        check("unreadable staged command fails, wrapper still reports",
              ok && g_code != 0 && g_code != -1 && !has("SHOULD-NOT-RUN"));
        check("session usable after that", RUN("echo after") && g_code == 0 && has("after"));
    }

#ifndef _WIN32
    // Line-width cap: the suffix lands right after the kept text, before the
    // PTY's \r\n (after the \r it overwrote the line's start once collapsed).
    {
        const char *lc = "printf 'S%.0s' $(seq 40); printf 'm%.0s' $(seq 2100); echo";
        check("over-long line: suffix before CR LF",
              run_cmd_mode(e, lc, strlen(lc), "safe")
              && g_code == 0 && has("mmm ...[+140 chars]\r\n"));
        check("wide mode: no per-line cap",
              run_cmd_mode(e, lc, strlen(lc), "wide")
              && g_code == 0 && !has("...[+") && has("mmmmmm\r\n"));
        check("full mode: no per-line cap",
              run_cmd_mode(e, lc, strlen(lc), "full")
              && g_code == 0 && !has("...[+") && has("mmmmmm\r\n"));
    }
#endif

    // Persistent shell is still healthy after all of the above.
    check("session still usable", RUN("echo alive") && g_code == 0 && has("alive"));
}

// Receive path: a maxFrame plaintext decrypts into edge_t.msg_buf, one byte
// more is refused (the backend must never send it).
static void recv_cap(void) {
    static uint8_t pt[BRIDGE_MAX_RECV_FRAME + 1], ct[BRIDGE_MAX_RECV_FRAME + 1 + NOISE_TAG_LEN];
    edge_t *e = calloc(1, sizeof *e);
    assert(e);
    e->noise.handshake_done = 1;
    noise_transport_t tx = {0};
    tx.send.has_key = e->noise.transport.recv.has_key = 1;   // shared all-zero key, nonce 0
    memset(pt, 'x', sizeof pt);
    int cn = noise_transport_write(&tx, ct, sizeof ct, pt, BRIDGE_MAX_RECV_FRAME);
    assert(cn > 0);
    check("1 MiB frame fits msg_buf",
          noise_ws_recv(&e->noise, ct, (size_t)cn, e->msg_buf, sizeof e->msg_buf) == BRIDGE_MAX_RECV_FRAME);
    check("ws rx capacity covers a maxFrame ciphertext",
          (size_t)cn + 14 <= BRIDGE_MAX_RECV_FRAME + NOISE_TAG_LEN + 16);
    cn = noise_transport_write(&tx, ct, sizeof ct, pt, BRIDGE_MAX_RECV_FRAME + 1);
    assert(cn > 0);
    check("1 MiB + 1 frame refused",
          noise_ws_recv(&e->noise, ct, (size_t)cn, e->msg_buf, sizeof e->msg_buf) < 0);
    free(e);
}

// Whole command on one line, escaped: it cannot forge a second log line.
static void test_cmdlog(edge_t *e) {
    snprintf(g_cmdlog, sizeof g_cmdlog, "build/test-commands.log");
    g_cmdlog_on = 1;
    (void)remove(g_cmdlog);
    static const char cmd[] = "echo a\n: '2026-01-01 run' \x1b[2J \\ő dst_0123456789abcdef0123456789abcdef; dst_12";
    run_cmd(e, cmd, sizeof cmd - 1);
    char got[512] = ""; FILE *f = fopen(g_cmdlog, "rb");
    size_t n = f ? fread(got, 1, sizeof got - 1, f) : 0;
    if (f) fclose(f);
    got[n] = '\0';
    const char *want = " run todo=- echo a\\n: '2026-01-01 run' \\x1b[2J \\\\ő dst_012345***; dst_12\n";
    if (n != 19 + strlen(want) || strcmp(got + 19, want) != 0) { g_fails++; fprintf(stderr, "FAIL cmdlog: %s\n", got); }
    (void)remove(g_cmdlog);
    g_cmdlog_on = 0;
}

int main(void) {
    g_shell = "noise";
    recv_cap();
#ifdef _WIN32
    const char *shells[] = { NULL };   // Git Bash, as the bridge resolves it
#else
    const char *shells[] = { "/bin/sh", "/bin/bash" };
#endif
    for (size_t i = 0; i < sizeof shells / sizeof *shells; i++) {
        g_shell = shells[i] ? shells[i] : "git-bash";
        if (shells[i] && access(g_shell, X_OK) != 0) { printf("skip [%s] not installed\n", g_shell); continue; }
        g_max_sessions = 4;
        edge_t *e = calloc(1, sizeof *e);
        assert(e);
        e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions);
        assert(e->sessions);
        e->noise.handshake_done = 1;
        session_t *s = &e->sessions[0];
        assert(bridge_pty_spawn(&s->pty, shells[i], NULL, /*no_echo=*/1) == 0);
        char init[BRIDGE_PTY_INIT_CAP];   // as handle_command does for a fresh shell
        size_t in_n = build_init_line(init, sizeof init);
        assert(in_n == 0 || bridge_pty_write_all(&s->pty, init, in_n) == 0);
        s->active = 1;
        s->state = SESS_IDLE;
        s->one_shot = 0;
        snprintf(s->session_id, sizeof s->session_id, "%s", TEST_SID);
        suite(e);
        test_cmdlog(e);
        bridge_pty_close(&s->pty);
        free(e->sessions);
        free(e);
    }
    if (g_fails) { fprintf(stderr, "%d failure(s)\n", g_fails); return 1; }
    printf("all ok\n");
    return 0;
}
