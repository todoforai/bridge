// Signing a machine in from its terminal goes on to pair the owner's phone
// (subcmd.c pair_after_login): one command, Enter skips, and it stays out of
// the way where nobody is there or something is trusted already.
//
// subcmd.c is included whole, with the backend and the sign-in replaced.
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#define LOGIN_IMPLEMENTATION
#define login_oneshot_rpc real_oneshot_rpc
#define login_device_flow real_device_flow
#include "login.h"
#undef login_oneshot_rpc
#undef login_device_flow
#undef LOGIN_IMPLEMENTATION

static char calls[256], finish[256];
static int tty = 1;
static const char PUB[] = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";

static int login_oneshot_rpc(const char *addr, const char *pin, const char *req, size_t n, char *resp, size_t cap, void *x) {
    (void)addr; (void)pin; (void)n; (void)x;
    const char *t = strstr(req, "\"type\":\"cli.pair.");
    assert(t && strstr(req, "\"deviceId\":\"dev_me\",\"secret\":\"s3cret\""));
    t += strlen("\"type\":\"cli.pair.");
    snprintf(calls + strlen(calls), sizeof calls - strlen(calls), "%.*s ", (int)strcspn(t, "\""), t);
    if (!strncmp(t, "finish", 6)) snprintf(finish, sizeof finish, "%s", req);
    if (!strncmp(t, "poll", 4)) snprintf(resp, cap, "{\"payload\":{\"pub\":\"%s\",\"nonce\":\"f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff\",\"kind\":\"mobile\",\"label\":\"Pixel\"}}", PUB);
    else snprintf(resp, cap, "{\"payload\":{}}");
    return 0;
}
static int login_device_flow(const char *addr, const char *kind, const char *name, const char *identity) {
    (void)addr; (void)kind; (void)name; (void)identity;
    login_credentials_t c; memset(&c, 0, sizeof c);
    snprintf(c.device_id, sizeof c.device_id, "dev_me");
    snprintf(c.device_secret, sizeof c.device_secret, "s3cret");
    snprintf(c.backend_pubkey, sizeof c.backend_pubkey, "%s", PUB);
    return login_save_credentials(&c);
}
#define isatty(fd) (tty)
#define SUBCMD_LOGIN_GIVEN
#include "../subcmd.c"

// The rest of what subcmd.c reaches; none of it is on this path.
int bridge_identity_json(char *buf, size_t cap, int full) { (void)buf; (void)cap; (void)full; return -1; }
ws_fd_t ws_tcp_connect(const char *h, uint16_t p, int t, char *e, size_t c) { (void)h; (void)p; (void)t; (void)e; (void)c; return -1; }
int adb_key_home(char *b, size_t c) { (void)b; (void)c; return -1; }
int adb_wake_pipe(const char *h, uint16_t p, int c) { (void)h; (void)p; (void)c; return -1; }

static int in_w;   // what the person types arrives here
// A fresh machine (no credentials, nothing trusted), then `login` with `typed` arriving after `after_ms`.
static int login(const char *typed, int after_ms, int argc, char **argv) {
    char home[256], cmd[600];   // one home: the config dir is looked up once per process
    snprintf(home, sizeof home, "%s/pair-login-%d", getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp", (int)getpid());
    snprintf(cmd, sizeof cmd, "rm -rf '%s' && mkdir -p '%s/.config/todoforai'", home, home);
    assert(system(cmd) == 0);
    setenv("HOME", home, 1); unsetenv("XDG_CONFIG_HOME");
    calls[0] = finish[0] = 0;
    pid_t kid = fork();
    if (kid == 0) { usleep((useconds_t)after_ms * 1000); if (write(in_w, typed, strlen(typed)) < 0) _exit(1); _exit(0); }
    int rc = cmd_login(argc, argv);
    waitpid(kid, NULL, 0);
    return rc;
}
static int trusted(void) {
    char path[600], buf[2000] = ""; snprintf(path, sizeof path, "%s/.config/todoforai/trusted-keys.json", getenv("HOME"));
    FILE *f = fopen(path, "r"); if (!f) return 0;
    size_t n = fread(buf, 1, sizeof buf - 1, f); fclose(f); buf[n] = 0;
    return strstr(buf, "\"mobile\"") && strstr(buf, "\"log\"") && strstr(buf, "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8") ? 1 : -1;
}

int main(void) {
    int p[2]; assert(pipe(p) == 0 && dup2(p[0], 0) == 0); in_w = p[1];
    setvbuf(stdin, NULL, _IONBF, 0);
    char *plain[] = { "login", NULL }, *nopair[] = { "login", "--no-pair", NULL };

    // The phone answers, the code is confirmed with Enter: signed in and paired by the one command.
    assert(login("\n", 2600, 1, plain) == 0);
    assert(!strcmp(calls, "init poll reveal finish ") && strstr(finish, "\"accepted\":true") && trusted() == 1);
    printf("ok 1 login pairs the phone\n");

    // "n" at the code: nothing is trusted, the phone is told, the machine stays signed in.
    assert(login("n\n", 2600, 1, plain) == 0);
    assert(!strcmp(calls, "init poll reveal finish ") && strstr(finish, "\"accepted\":false") && trusted() == 0);
    login_credentials_t c; assert(login_load_credentials(&c) == 0 && !strcmp(c.device_id, "dev_me"));
    printf("ok 2 a refused code trusts nothing\n");

    // Enter while waiting skips: the phone's answer is never asked for.
    assert(login("\n", 0, 1, plain) == 0);
    assert(!strcmp(calls, "init ") && trusted() == 0);
    printf("ok 3 Enter skips\n");

    // Nobody there (no terminal), or told not to: the backend is not even asked.
    tty = 0; assert(login("", 0, 1, plain) == 0 && !calls[0]); tty = 1;
    assert(login("", 0, 2, nopair) == 0 && !calls[0]);
    printf("ok 4 not offered without a terminal, or with --no-pair\n");
    char cmd[600]; snprintf(cmd, sizeof cmd, "rm -rf '%s'", getenv("HOME")); assert(system(cmd) == 0);
    printf("all ok\n");
    return 0;
}
