// CLI subcommands: login / logout / enroll / whoami / help.

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include "subcmd.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#ifdef _WIN32
#include <conio.h>
#include <io.h>
#define isatty _isatty
#else
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>
#endif

#include "args.h"
#include "identity.h"
#include "noise.h"

#ifndef SUBCMD_LOGIN_GIVEN   // test/test_pair_login.c brings login.h, with the backend replaced
#define LOGIN_IMPLEMENTATION
#endif
#include "login.h"
#include "grant.h"

// --host / --port / --ttl are dev flags, parsed but omitted from help.
const char *USAGE_MAIN = "";

int bridge_select_profile(const char *profile, const char *host) {
    if (!profile && login_is_local_host(host)) profile = "dev";
    // The env profile comes from an enclosing bridge on ITS backend; an explicit
    // --host may be another backend, so only honour it when no host is given.
    if (!profile && !host) {
        const char *env = getenv("TODOFORAI_PROFILE");
        if (env && env[0]) profile = env;
    }
    return profile ? login_set_profile(profile) : 0;
}

static void resolve_backend_addr(const char *host, const char *port_s,
                                 char *addr_buf, size_t addr_cap) {
    // Precedence: --host flag → saved profile creds → env → prod default.
    login_credentials_t saved;
    (void)login_load_credentials(&saved);
    if (!host && saved.backend_host[0]) host = saved.backend_host;

    if (!host)   host   = getenv("NOISE_BACKEND_HOST");
    if (!port_s) port_s = getenv("NOISE_BACKEND_PORT");

    if (!host) host = LOGIN_DEFAULT_BACKEND_HOST;
    if (!port_s) {
        port_s = login_is_local_host(host) ? LOGIN_DEV_NOISE_PORT : LOGIN_DEFAULT_NOISE_PORT;
        fprintf(stderr, "[bridge] no port specified for host=%s, defaulting to %s (set NOISE_BACKEND_PORT or --port to override)\n", host, port_s);
    }
    snprintf(addr_buf, addr_cap, "%s:%s", host, port_s);
}

// Extract nested "device":{...} and optional "user":{...} from a response.
static int parse_device_creds(const char *resp, login_credentials_t *creds) {
    memset(creds, 0, sizeof(*creds));
    const char *dev = strstr(resp, "\"device\"");
    if (!dev) return -1;
    dev = strchr(dev, '{');
    if (!dev) return -1;
    json_find_string(dev, "id",     creds->device_id,     sizeof(creds->device_id));
    json_find_string(dev, "secret", creds->device_secret, sizeof(creds->device_secret));
    json_find_string(dev, "name",   creds->device_name,   sizeof(creds->device_name));
    // Top-level apiToken (dst_…): a ready-to-use device-session token so
    // credentials.json is complete before the daemon reconnects. Optional —
    // older backends omit it and the daemon fills it in via subagent_token.
    json_find_string(resp, "apiToken", creds->api_token, sizeof(creds->api_token));
    const char *usr = strstr(resp, "\"user\"");
    if (usr && (usr = strchr(usr, '{'))) {
        json_find_string(usr, "id",    creds->user_id,    sizeof(creds->user_id));
        json_find_string(usr, "email", creds->user_email, sizeof(creds->user_email));
        json_find_string(usr, "name",  creds->user_name,  sizeof(creds->user_name));
    }
    return (creds->device_id[0] && creds->device_secret[0]) ? 0 : -1;
}

// Redeem an enrollment token for device credentials and save them.
// Backend pubkey is learned via TOFU on the handshake and persisted with creds.
static int redeem_enroll_token(const char *token, const char *device_name,
                               const char *host, const char *port_s) {
    char addr_buf[280];
    resolve_backend_addr(host, port_s, addr_buf, sizeof(addr_buf));

    uint8_t id_bytes[4]; char id_hex[9];
    noise_random(id_bytes, 4);
    login_hex_encode(id_hex, id_bytes, 4);

    char identity[1024];
    int ilen = bridge_identity_json(identity, sizeof(identity), 1);
    if (ilen < 0) { fprintf(stderr, "error: failed to gather identity\n"); return -1; }

    char name_field[300] = "";
    if (device_name && *device_name) {
        // Device name doubles as the agent's tool-call alias suffix
        // (`bash_<name>`), so it must be a clean identifier: letters, digits
        // and `_` only (no `-`), starting alphanumeric, max 64. Reject here
        // for a clear message instead of letting the backend 400.
        size_t dlen = strlen(device_name);
        if (dlen > 64 || !isalnum((unsigned char)device_name[0])) {
            fprintf(stderr, "error: device name must start with a letter or number and be <=64 chars\n"); return -1;
        }
        for (size_t i = 0; i < dlen; i++) {
            char c = device_name[i];
            if (!isalnum((unsigned char)c) && c != '_') {
                fprintf(stderr, "error: device name can only contain letters, numbers and underscores\n"); return -1;
            }
        }
        char name_esc[256];
        if (json_escape_buf(name_esc, sizeof(name_esc), device_name) != 0) {
            fprintf(stderr, "error: device name too long\n"); return -1;
        }
        snprintf(name_field, sizeof(name_field), ",\"deviceName\":\"%s\"", name_esc);
    }

    char req[2048];
    int n = snprintf(req, sizeof(req),
        "{\"id\":\"%s\",\"type\":\"cli.enroll.redeem\","
        "\"payload\":{\"token\":\"%s\"%s,\"identity\":%s}}",
        id_hex, token, name_field, identity);
    if (n < 0 || (size_t)n >= sizeof(req)) { fprintf(stderr, "error: payload too long\n"); return -1; }

    char resp[LOGIN_CONFIG_MAX];
    char learned_pub[65] = {0};
    int rn = login_oneshot_rpc(addr_buf, NULL, req, (size_t)n, resp, sizeof(resp), learned_pub);
    if (rn < 0) { fprintf(stderr, "error: enroll redeem request failed\n"); return -1; }

    if (json_envelope_is_error(resp)) {
        char err_msg[256];
        json_find_string(resp, "message", err_msg, sizeof(err_msg));
        fprintf(stderr, "error: %s\n", err_msg[0] ? err_msg : resp);
        return -1;
    }

    login_credentials_t creds;
    if (parse_device_creds(resp, &creds) < 0) {
        fprintf(stderr, "error: unexpected response: %s\n", resp);
        return -1;
    }

    // Persist backend host + TOFU pubkey so the daemon reconnects without flags.
    const char *bcolon = strrchr(addr_buf, ':');
    size_t bhlen = bcolon ? (size_t)(bcolon - addr_buf) : strlen(addr_buf);
    if (bhlen >= sizeof(creds.backend_host)) bhlen = sizeof(creds.backend_host) - 1;
    memcpy(creds.backend_host, addr_buf, bhlen);
    creds.backend_host[bhlen] = '\0';
    snprintf(creds.backend_pubkey, sizeof(creds.backend_pubkey), "%s", learned_pub);

    if (login_save_credentials(&creds) < 0) {
        fprintf(stderr, "error: failed to save credentials\n");
        return -1;
    }
    char path[1024];
    login_config_path(path, sizeof(path));
    fprintf(stderr, "\033[32m\xe2\x9c\x85 Enrolled as %s (device %s). Credentials saved to %s\033[0m\n",
            creds.device_name, creds.device_id, path);
    return 0;
}

static int pair_run(const char *addr, const login_credentials_t *creds, int skippable);
#define PAIR_SKIPPED 2

// A person just signed this machine in from its terminal: the moment to pair
// their phone too, so one command does both. Only where nothing is trusted yet
// (no key file, here or from IT), and never in the way: Enter skips, and a
// pairing that fails leaves the machine signed in and says how to retry.
static int g_pair_on_login = 1;   // login --no-pair

static void pair_after_login(const char *host, const char *port_s) {
    login_credentials_t creds;
    char addr[280];
    if (!g_pair_on_login || !isatty(0) || !isatty(1)) return;
    bridge_grant_load();
    if (bridge_grant_mode() != GRANT_OFF) return;
    memset(&creds, 0, sizeof creds);
    if (login_load_credentials(&creds) < 0 || !creds.device_id[0] || !creds.device_secret[0] || !creds.backend_pubkey[0]) return;
    resolve_backend_addr(host, port_s, addr, sizeof addr);
    printf("\nOne more step keeps this machine yours even if our servers are breached:\nit then runs only what your own devices sign.\n");
    int rc = pair_run(addr, &creds, 1);
    if (rc == PAIR_SKIPPED) printf("Skipped.\n");
    else if (rc != 0) fprintf(stderr, "Not paired; this machine is signed in all the same. Retry with `todoforai-bridge trust pair`.\n");
}

int cmd_login(int argc, char **argv) {
    // Note: --profile is intentionally undocumented (advanced/dev multi-account).
    static const char *USAGE = "login [--device-name NAME] [--token TOKEN] [--no-browser] [--no-pair]";
    const char *device_name = NULL;
    const char *token       = NULL;
    const char *host        = NULL;
    const char *port_s      = NULL;
    const char *profile     = NULL;
    ko_longopt_t longopts[] = {
        { "help",          ko_no_argument,       'h' },
        { "device-name",   ko_required_argument, 'n' },
        { "token",         ko_required_argument, 't' },
        { "host",          ko_required_argument, 'H' },
        { "port",          ko_required_argument, 'p' },
        { "profile",       ko_required_argument, 'P' },
        { "no-browser",    ko_no_argument,       'B' },
        { "no-pair",       ko_no_argument,       'N' },
        { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hn:t:H:p:P:", longopts)) >= 0) {
        if      (c == 'h') { cli_usage(stdout, "todoforai-bridge", USAGE); return CMD_RC_HELP; }
        else if (c == 'B') login_set_open_browser(0);
        else if (c == 'N') g_pair_on_login = 0;
        else if (c == 'n') device_name = opt.arg;
        else if (c == 't') token = opt.arg;
        else if (c == 'H') host = opt.arg;
        else if (c == 'p') port_s = opt.arg;
        else if (c == 'P') profile = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE, argc, argv, &opt, c);
    }
    // Mirror the daemon: a local --host with no explicit --profile logs into
    // the "dev" profile so dev creds land in the same place the daemon reads.
    if (bridge_select_profile(profile, host) < 0) return 2;
    return bridge_login_run(device_name, token, host, port_s);
}

// ── login subcommand ────────────────────────────────────────────────────────

int bridge_login_run(const char *device_name, const char *token,
                     const char *host, const char *port_s) {
    // Already logged in? Reuse — `logout` first to switch user/device.
    login_credentials_t existing;
    memset(&existing, 0, sizeof(existing));
    if (login_load_credentials(&existing) == 0
        && existing.device_id[0] && existing.device_secret[0]) {
        const char *who = existing.user_email[0] ? existing.user_email
                        : existing.user_name[0]  ? existing.user_name
                        : "(unknown user)";
        fprintf(stderr,
            "\033[33mAlready logged in as %s (device %s). Reusing existing credentials.\033[0m\n"
            "Run `todoforai-bridge logout` first to switch user/device.\n",
            who, existing.device_id);
        return 0;
    }

    // Token: non-interactive (sandbox /init, scripted installs).
    // No token: interactive device-code flow + browser.
    if (token && *token) {
        return redeem_enroll_token(token, device_name, host, port_s) == 0 ? 0 : 1;
    }
    char addr_buf[280];
    resolve_backend_addr(host, port_s, addr_buf, sizeof(addr_buf));
    // Send identity (incl. machine_id) so the backend dedupes by stable host
    // id — same path as enroll redeem. Without this, logout+login on the same
    // PC mints a fresh Device row every time. Best-effort: if gathering fails
    // (e.g. truncation on weird hosts), log in without it — backend just falls
    // back to create-new, same as old bridges.
    char identity[1024];
    const char *identity_arg = bridge_identity_json(identity, sizeof(identity), 1) >= 0
                                 ? identity : NULL;
    if (login_device_flow(addr_buf, "bridge", device_name, identity_arg) != 0) return 1;
    pair_after_login(host, port_s);
    return 0;
}

// ── enroll subcommand ───────────────────────────────────────────────────────

int cmd_enroll(int argc, char **argv) {
    static const char *USAGE = "enroll";
    long ttl_sec = 300;
    const char *host    = NULL;
    const char *port_s  = NULL;
    const char *profile = NULL;
    ko_longopt_t longopts[] = {
        { "help",          ko_no_argument,       'h' },
        { "ttl",           ko_required_argument, 'T' },
        { "host",          ko_required_argument, 'H' },
        { "port",          ko_required_argument, 'p' },
        { "profile",       ko_required_argument, 'P' },
        { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hT:H:p:P:", longopts)) >= 0) {
        if      (c == 'h') { cli_usage(stdout, "todoforai-bridge", USAGE); return 0; }
        else if (c == 'T') ttl_sec = atol(opt.arg);
        else if (c == 'H') host = opt.arg;
        else if (c == 'p') port_s = opt.arg;
        else if (c == 'P') profile = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE, argc, argv, &opt, c);
    }
    if (bridge_select_profile(profile, host) < 0) return 2;

    // Only a logged-in bridge can mint enrollment tokens.
    login_credentials_t creds;
    memset(&creds, 0, sizeof(creds));
    if (login_load_credentials(&creds) < 0 || !creds.device_id[0] || !creds.device_secret[0]) {
        fprintf(stderr, "error: no device credentials found. Run `todoforai-bridge login` first.\n");
        return 1;
    }
    if (!creds.backend_pubkey[0]) {
        fprintf(stderr, "error: credentials are missing backend pubkey. Run `todoforai-bridge logout && todoforai-bridge login` to refresh.\n");
        return 1;
    }

    char addr_buf[280];
    resolve_backend_addr(host, port_s, addr_buf, sizeof(addr_buf));

    uint8_t id_bytes[4]; char id_hex[9];
    noise_random(id_bytes, 4);
    login_hex_encode(id_hex, id_bytes, 4);

    char req[1024];
    int n = snprintf(req, sizeof(req),
        "{\"id\":\"%s\",\"type\":\"cli.enroll.mint\","
        "\"payload\":{\"deviceId\":\"%s\",\"secret\":\"%s\",\"ttlSec\":%ld}}",
        id_hex, creds.device_id, creds.device_secret, ttl_sec);
    if (n < 0 || (size_t)n >= sizeof(req)) { fprintf(stderr, "error: request too long\n"); return 1; }

    char resp[LOGIN_CONFIG_MAX];
    int rn = login_oneshot_rpc(addr_buf, creds.backend_pubkey, req, (size_t)n, resp, sizeof(resp), NULL);
    if (rn < 0) { fprintf(stderr, "error: mint request failed\n"); return 1; }

    if (json_envelope_is_error(resp)) {
        char err_msg[256];
        json_find_string(resp, "message", err_msg, sizeof(err_msg));
        fprintf(stderr, "error: %s\n", err_msg[0] ? err_msg : resp);
        return 1;
    }

    char token[256], expires[32];
    json_find_string(resp, "token",     token,   sizeof(token));
    json_find_string(resp, "expiresIn", expires, sizeof(expires));
    if (!token[0]) { fprintf(stderr, "error: no token in response: %s\n", resp); return 1; }

    fprintf(stderr, "\033[1m\xf0\x9f\x94\x91 Enrollment token (expires in %s s):\033[0m\n", expires[0] ? expires : "?");
    printf("%s\n", token);
    fprintf(stderr, "\n\033[2mRun on the new host:\033[0m\n");
    fprintf(stderr, "  todoforai-bridge login --token %s\n", token);
    return 0;
}

// ── trust pair subcommand ───────────────────────────────────────────────────
// The exchange and why it resists a breached backend: grant.h, "Pairing".

// What the backend sends is shown in a terminal and the backend may be hostile: printable ASCII only.
static void plain(char *s) {
    for (; *s; s++) if ((unsigned char)*s < 0x20 || (unsigned char)*s > 0x7e) *s = '?';
}

static int pair_rpc(const char *addr, const login_credentials_t *c, const char *type,
                    const char *extra, char *resp, size_t cap) {
    uint8_t id_bytes[4]; char id_hex[9], req[1024], dev[300], sec[300];
    noise_random(id_bytes, 4);
    login_hex_encode(id_hex, id_bytes, 4);
    if (json_escape_buf(dev, sizeof dev, c->device_id) != 0 || json_escape_buf(sec, sizeof sec, c->device_secret) != 0) return -1;
    int n = snprintf(req, sizeof req, "{\"id\":\"%s\",\"type\":\"%s\",\"payload\":{\"deviceId\":\"%s\",\"secret\":\"%s\"%s}}",
                     id_hex, type, dev, sec, extra);
    if (n < 0 || (size_t)n >= sizeof req) return -1;
    if (login_oneshot_rpc(addr, c->backend_pubkey, req, (size_t)n, resp, cap, NULL) < 0) {
        fprintf(stderr, "error: cannot reach the backend\n"); return -1;
    }
    if (json_envelope_is_error(resp)) {
        char msg[256];
        json_find_string(resp, "message", msg, sizeof msg);
        plain(msg);
        fprintf(stderr, "error: %s\n", msg[0] ? msg : "the backend refused");
        return -1;
    }
    return 0;
}

// Enter pressed on the terminal within `ms`? The line is consumed.
static int enter_within(int ms) {
#ifdef _WIN32
    for (; ms > 0; ms -= 100) {
        while (_kbhit()) { int ch = _getch(); if (ch == '\r' || ch == '\n') return 1; }
        login_sleep_ms(100);
    }
    return 0;
#else
    fd_set in; FD_ZERO(&in); FD_SET(0, &in);
    struct timeval tv = { ms / 1000, (ms % 1000) * 1000 };
    if (select(1, &in, NULL, NULL, &tv) <= 0) return 0;
    char line[64];
    return fgets(line, sizeof line, stdin) != NULL;
#endif
}

// Drop what was typed before the question was on screen: an Enter meant for
// the wait must not answer for a code nobody has compared yet.
static void discard_typed(void) {
#ifdef _WIN32
    while (_kbhit()) (void)_getch();
#else
    (void)tcflush(0, TCIFLUSH);
#endif
}

// The exchange with whichever of the owner's devices answers. `skippable`: Enter
// gives up the wait (sign-in offers pairing; it must not hold anyone up).
// 0 = paired, PAIR_SKIPPED, 1 = failed (said on stderr).
static int pair_run(const char *addr, const login_credentials_t *creds, int skippable) {
    uint8_t nb[PAIR_NONCE], np[PAIR_NONCE], pub[32];
    uint8_t commit[32];
    char commit_s[65], extra[160];
    static char resp[LOGIN_CONFIG_MAX];
    if (noise_random(nb, sizeof nb) != 0) { fprintf(stderr, "error: no randomness\n"); return 1; }
    bridge_pair_commit(nb, commit);
    login_hex_encode(commit_s, commit, sizeof commit);
    snprintf(extra, sizeof extra, ",\"commit\":\"%s\"", commit_s);
    if (pair_rpc(addr, creds, "cli.pair.init", extra, resp, sizeof resp) < 0) return 1;

    printf(skippable ? "Your phone is asking to pair with this machine: open the alert, or TODO for AI, Settings, Pair with a machine.\n"
                       "Waiting for it (Enter skips; `todoforai-bridge trust pair` does it later)...\n"
                     : "Open TODO for AI on your phone: Settings, Pair with a machine.\nWaiting for it (5 minutes)...\n");
    fflush(stdout);
    char pub_s[80] = "", np_s[40] = "", kind[16] = "", label[128] = "";
    for (int i = 0; i < 150 && !pub_s[0]; i++) {
        if (!skippable) login_sleep_ms(2000);
        else if (enter_within(2000)) return PAIR_SKIPPED;
        if (pair_rpc(addr, creds, "cli.pair.poll", "", resp, sizeof resp) < 0) return 1;
        json_find_string(resp, "pub", pub_s, sizeof pub_s);
    }
    if (!pub_s[0]) { fprintf(stderr, "error: no phone answered\n"); return 1; }
    json_find_string(resp, "nonce", np_s, sizeof np_s);
    json_find_string(resp, "kind",  kind, sizeof kind);
    json_find_string(resp, "label", label, sizeof label);
    if (strlen(pub_s) != 64 || login_hex_decode(pub, sizeof pub, pub_s) < 0 ||
        strlen(np_s) != 2 * PAIR_NONCE || login_hex_decode(np, sizeof np, np_s) < 0) {
        fprintf(stderr, "error: the answer was malformed\n"); return 1;
    }
    static const char *const KINDS[] = { "mobile", "web", "desktop", "cli" };
    int known = 0;
    for (size_t i = 0; i < sizeof KINDS / sizeof *KINDS; i++) known |= !strcmp(kind, KINDS[i]);
    if (!known) { fprintf(stderr, "error: the answer was malformed\n"); return 1; }
    plain(label);

    // Only now, with the key fixed, does the nonce leave this machine.
    char nb_s[2 * PAIR_NONCE + 1], code[PAIR_CODE + 1];
    login_hex_encode(nb_s, nb, sizeof nb);
    snprintf(extra, sizeof extra, ",\"nonce\":\"%s\"", nb_s);
    if (pair_rpc(addr, creds, "cli.pair.reveal", extra, resp, sizeof resp) < 0) return 1;
    bridge_pair_code(creds->device_id, kind, pub, nb, np, code);

    char ans[8];
    const char *why;
    discard_typed();
    printf("\n  %.4s-%s\n\n%s (%s) must show the same code.\nPress Enter if it does, or type n: ", code, code + 4, label[0] ? label : "Your device", kind);
    fflush(stdout);
    if (!fgets(ans, sizeof ans, stdin) || (ans[0] != '\n' && ans[0] != 'y' && ans[0] != 'Y')) why = "not paired";
    else why = bridge_grant_trust(pub, kind, label);

    // The decision is made and kept here; the phone is only told, so it knows whether to sign for us.
    snprintf(extra, sizeof extra, ",\"commit\":\"%s\",\"accepted\":%s", commit_s, why ? "false" : "true");
    int told = pair_rpc(addr, creds, "cli.pair.finish", extra, resp, sizeof resp) == 0;
    if (why) { fprintf(stderr, "error: %s\n", why); return 1; }
    if (!told) { fprintf(stderr, "The key is saved, but your phone does not know it. Run `todoforai-bridge trust pair` again.\n"); return 1; }
    printf("Your phone should now say it is paired. If it does not, run this again with its screen open.\n");
    if (bridge_grant_mode() != GRANT_ENFORCE)
        printf("\nMode is log: nothing is refused yet, the bridge only reports what it would refuse.\n"
               "Once your phone's grants arrive as expected, turn protection on:\n  todoforai-bridge trust mode enforce\n");
    return 0;
}

int cmd_trust_pair(int argc, char **argv) {
    static const char *USAGE = "trust pair";
    const char *host = NULL, *port_s = NULL, *profile = NULL;
    ko_longopt_t longopts[] = {
        { "help", ko_no_argument, 'h' }, { "host", ko_required_argument, 'H' },
        { "port", ko_required_argument, 'p' }, { "profile", ko_required_argument, 'P' }, { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hH:p:P:", longopts)) >= 0) {
        if      (c == 'h') { cli_usage(stdout, "todoforai-bridge", USAGE); return 0; }
        else if (c == 'H') host = opt.arg;
        else if (c == 'p') port_s = opt.arg;
        else if (c == 'P') profile = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE, argc, argv, &opt, c);
    }
    if (bridge_select_profile(profile, host) < 0) return 2;

    login_credentials_t creds;
    memset(&creds, 0, sizeof creds);
    if (login_load_credentials(&creds) < 0 || !creds.device_id[0] || !creds.device_secret[0] || !creds.backend_pubkey[0]) {
        fprintf(stderr, "error: this machine is not signed in. Run `todoforai-bridge login` first.\n");
        return 1;
    }
    char addr[280];
    resolve_backend_addr(host, port_s, addr, sizeof addr);
    return pair_run(addr, &creds, 0);
}

// ── whoami subcommand ───────────────────────────────────────────────────────

int cmd_whoami(int argc, char **argv) {
    static const char *USAGE = "whoami";
    const char *profile = NULL, *host = NULL;
    ko_longopt_t longopts[] = {
        { "help",    ko_no_argument,       'h' },
        { "profile", ko_required_argument, 'P' },
        { "host",    ko_required_argument, 'H' },
        { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hP:H:", longopts)) >= 0) {
        if      (c == 'h') { cli_usage(stdout, "todoforai-bridge", USAGE); return 0; }
        else if (c == 'P') profile = opt.arg;
        else if (c == 'H') host = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE, argc, argv, &opt, c);
    }
    if (bridge_select_profile(profile, host) < 0) return 2;
    return login_print_whoami("todoforai-bridge");
}

// ── logout ──────────────────────────────────────────────────────────────────

int cmd_logout(int argc, char **argv) {
    static const char *USAGE = "logout";
    const char *profile = NULL, *host = NULL;
    ko_longopt_t longopts[] = {
        { "help",    ko_no_argument,       'h' },
        { "profile", ko_required_argument, 'P' },
        { "host",    ko_required_argument, 'H' },
        { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hP:H:", longopts)) >= 0) {
        if      (c == 'h') { cli_usage(stdout, "todoforai-bridge", USAGE); return 0; }
        else if (c == 'P') profile = opt.arg;
        else if (c == 'H') host = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE, argc, argv, &opt, c);
    }
    // Same profile resolution as login/daemon, so `logout --host localhost`
    // clears the dev profile instead of the prod default.
    if (bridge_select_profile(profile, host) < 0) return 2;
    return login_logout("todoforai-bridge");
}

// ── help ────────────────────────────────────────────────────────────────────

void print_help(void) {
    printf("todoforai-bridge " BRIDGE_VERSION " — TODO for AI bridge\n\n"
           "Usage: todoforai-bridge [command] [options]\n\n"
           "  (no args)            run the bridge (logs in on first run)\n"
           "  login                log in this device  [--token T] [--device-name NAME] [--no-browser]\n"
           "  logout               remove credentials\n"
           "  whoami               show current user/device\n"
           "  enroll               print a token to provision another device\n"
           "  update               install the latest release\n"
           "  policy               confine the backend to listed workspaces on this device\n"
           "  trust                require grants signed by your own devices for backend requests\n"
           "  config               keep-awake on|off: no system sleep while agents work\n\n"
           "      --kill           replace a bridge already running for this device\n"
           "      --mayfly TODO    ephemeral session scoped to that todo (used by tfa-cli --isolated)\n"
           "      --workspace P    workspace root for --mayfly (default: cwd)\n"
           "      --session-token T  authenticate --mayfly with a token instead of this\n"
           "                       device's credentials (env: TODOFORAI_MAYFLY_TOKEN)\n"
           "  -h, --help           show this help\n"
           "  -v, --version        print version\n\n"
           "Docs: https://docs.todofor.ai\n");
}

// ---------------------------------------------------------------------------
// `adb connect|pair|disconnect <phone>[:port] [args…]` — POSIX: argv[0]
// dispatch via the ~/.todoforai/tools/bin/adb symlink (on every RUN's PATH, so
// it works under timeout, scripts, subprocesses); Windows: the adb() shell
// function → `<bridge> __adb`.
// Asks the daemon's loopback server (GET /adb?phone=&port=) for the relay
// port and execs the real adb against 127.0.0.1:<port>. Anything that
// already looks like host:port (digits/dots/colons only) is passed through
// untouched, so `adb connect 192.168.1.5:5555` keeps working.
// ---------------------------------------------------------------------------
#include "identity_server.h"  // IDENTITY_SERVER_PORT*
#include "json.h"
#include "ws.h"               // ws_tcp_connect (also WSAStartup on Windows)
#include "adb_relay.h"        // adb_key_home, ADB_KEY_SERVER_PORT
#ifdef _WIN32
#  include <windows.h>
#  include "tools.h"          // bridge_win_quote_arg
#  define poll WSAPoll
#  define adb_sock_close closesocket
#else
#  include <poll.h>
#  include <sys/socket.h>
#  include <unistd.h>
#  define adb_sock_close close
#endif

// Stock adb targets: `host:port`, `host` (default 5555), IPv6 `[::1]:5555`,
// `vsock:…`, `localfilesystem:…`, `emulator-5554`, `localhost`, `*.local`.
// A phone name has spaces or chars no hostname has (e.g. the apostrophe in
// "Marcell's S24"), or no dot/colon at all — but "localhost"/"emulator-N"
// are not phone names. Anything hostname-shaped goes to the real adb.
static int looks_like_hostport(const char *s) {
    if (!*s) return 0;
    if (strncmp(s, "vsock:", 6) == 0 || strncmp(s, "localfilesystem:", 16) == 0 || strncmp(s, "emulator-", 9) == 0) return 1;
    if (strcmp(s, "localhost") == 0) return 1;
    int has_sep = 0;
    for (const char *c = s; *c; c++) {
        if (*c == '.' || *c == ':') has_sep = 1;
        else if (!((*c >= '0' && *c <= '9') || (*c >= 'a' && *c <= 'z') || (*c >= 'A' && *c <= 'Z') || *c == '-' || *c == '[' || *c == ']' || *c == '_')) return 0;
    }
    return has_sep;
}

static int url_encode(const char *in, char *out, size_t cap) {
    size_t o = 0;
    for (const char *c = in; *c; c++) {
        unsigned char ch = (unsigned char)*c;
        int safe = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.';
        if (safe) { if (o + 1 >= cap) return -1; out[o++] = (char)ch; }
        else { if (o + 4 >= cap) return -1; o += (size_t)snprintf(out + o, cap - o, "%%%02X", ch); }
    }
    out[o] = '\0';
    return 0;
}

// Returns relay port, or 0 with err. `last_err` (optional) receives the
// backend's most recent close reason for this relay.
static uint16_t ask_daemon(uint16_t srv_port, const char *phone, const char *pspec, char *err, size_t err_cap,
                           char *last_err, size_t last_err_cap, int forget) {
    char enc[256];
    if (url_encode(phone, enc, sizeof enc) != 0) { snprintf(err, err_cap, "phone name too long"); return 0; }
    ws_fd_t fd = ws_tcp_connect("127.0.0.1", srv_port, 1000, err, err_cap);
    if (fd == WS_INVALID_FD) { snprintf(err, err_cap, "bridge daemon not running on this machine"); return 0; }
    char req[512];
    int n = snprintf(req, sizeof req, "GET /adb?phone=%s&port=%s%s HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n", enc, pspec, forget ? "&forget=1" : "");
    size_t off = 0;
    while (off < (size_t)n) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        if (poll(&p, 1, 1000) <= 0) break;
        int w = (int)send(fd, req + off, (int)((size_t)n - off), 0);
        if (w <= 0) break;
        off += (size_t)w;
    }
    char resp[1024] = {0}; size_t rl = 0;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 3000) <= 0) break;
        int r = (int)recv(fd, resp + rl, (int)(sizeof resp - 1 - rl), 0);
        if (r <= 0) break;
        rl += (size_t)r;
        if (rl + 1 >= sizeof resp) break;
    }
    adb_sock_close(fd);
    const char *body = strstr(resp, "\r\n\r\n");
    if (!body) { snprintf(err, err_cap, "bad reply from bridge daemon"); return 0; }
    body += 4;
    if (strncmp(resp, "HTTP/1.0 200", 12) != 0) { snprintf(err, err_cap, "%s", *body ? body : "bridge refused"); return 0; }
    long port = 0;
    if (!json_get_long(body, strlen(body), "port", &port) || port <= 0 || port > 65535) { snprintf(err, err_cap, "bad reply from bridge daemon"); return 0; }
    if (last_err) { size_t ln = 0; if (!json_get_str_decoded(body, strlen(body), "lastError", last_err, last_err_cap, &ln)) last_err[0] = 0; }
    return (uint16_t)port;
}

// Dial the relay once and see whether the far end hangs up at once (phone
// offline, dial refused): adbd never speaks first, so a quick EOF is a
// refusal. Returns 1 if refused.
static int probe_refused(uint16_t port) {
    char err[64];
    ws_fd_t fd = ws_tcp_connect("127.0.0.1", port, 1000, err, sizeof err);
    if (fd == WS_INVALID_FD) return 1;
    struct pollfd p = { .fd = fd, .events = POLLIN };
    int refused = 0;
    // Only an EOF/error within the window counts; silence is a live adbd.
    if (poll(&p, 1, 1500) > 0) { char b[8]; refused = recv(fd, b, sizeof b, MSG_PEEK) <= 0; }
    adb_sock_close(fd);
    return refused;
}

#ifndef _WIN32
#  include <sys/stat.h>
#  ifdef __APPLE__
#    include <mach-o/dyld.h>
#  endif
// stat() of the running executable (follows to the inode, so hard links match).
static int self_exe_stat(struct stat *st) {
#  ifdef __APPLE__
    char buf[4096]; uint32_t sz = sizeof buf;
    return _NSGetExecutablePath(buf, &sz) == 0 ? stat(buf, st) : -1;
#  else
    return stat("/proc/self/exe", st);
#  endif
}
#endif

#ifndef _WIN32
#include <sys/file.h>
#include <glob.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>
#include <time.h>

// Only the bridge's private adb server. Never manage a user's own transports.
static int private_adb(char *home, size_t cap) {
    char key[1100];
    return !getenv("ANDROID_ADB_SERVER_PORT") && !getenv("ADB_SERVER_SOCKET") &&
        adb_key_home(home, cap) && snprintf(key, sizeof key, "%s/.android/adbkey", home) < (int)sizeof key && access(key, R_OK) == 0;
}

static int adb_lock(const char *home, const char *name, int mode) {
    char path[1152];
    snprintf(path, sizeof path, "%s/%s.lock", home, name);
    int fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    // A quick reconnect can reuse a watcher before it notices cancellation.
    // Re-arm it under connect.lock even if it still owns the serial lock.
    if (fd >= 0 && (mode & LOCK_NB) && ftruncate(fd, 1)) { close(fd); return -1; }
    if (fd >= 0 && flock(fd, mode) != 0) { close(fd); return -1; }
    return fd;
}

// adb smart socket: host:track-devices pushes a snapshot on every state change.
// A fresh host:devices inside the lock, not a queued event, decides whether to reset.
static int adb_read(int fd, char *buf, size_t len) {
    while (len) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 10000) <= 0) return 0;
        ssize_t n = read(fd, buf, len);
        if (n <= 0) return 0;
        len -= n; buf += n;
    }
    return 1;
}
static int adb_request(const char *command, const char *serial) {
    char msg[128], err[80], ok[4];
    int len = snprintf(msg + 4, sizeof msg - 4, "host:%s%s%s", command, serial ? ":" : "", serial ? serial : "");
    if (len <= 0 || len >= (int)sizeof msg - 4) return -1;
    char hdr[5]; snprintf(hdr, sizeof hdr, "%04x", (unsigned)len); memcpy(msg, hdr, 4);
    int fd = ws_tcp_connect("127.0.0.1", atoi(ADB_KEY_SERVER_PORT), 1000, err, sizeof err);
    if (fd < 0) return -1;
    if (write(fd, msg, len + 4) == len + 4 && adb_read(fd, ok, 4) && !memcmp(ok, "OKAY", 4)) return fd;
    close(fd); return -1;
}
static int adb_frame(int fd, char *buf) {
    char hdr[5] = {0};
    if (!adb_read(fd, hdr, 4) || strspn(hdr, "0123456789abcdefABCDEF") != 4) return 0;
    unsigned n = (unsigned)strtoul(hdr, NULL, 16);
    buf[n] = 0;
    return adb_read(fd, buf, n);
}
enum link_state { LINK_ERROR, MISSING, OFFLINE, HANDSHAKE, CONNECTED, OTHER };
static enum link_state adb_state(const char *serial) {
    char buf[65536];
    int fd = adb_request("devices", NULL);
    if (fd < 0) return LINK_ERROR;
    int ok = adb_frame(fd, buf); close(fd);
    if (!ok) return LINK_ERROR;
    size_t n = strlen(serial);
    for (char *line = strtok(buf, "\n"); line; line = strtok(NULL, "\n")) {
        if (strncmp(line, serial, n) || line[n] != '\t') continue;
        const char *state = line + n + 1;
        if (!strcmp(state, "connecting") || !strcmp(state, "authorizing")) return HANDSHAKE;
        return !strcmp(state, "device") ? CONNECTED : !strcmp(state, "offline") ? OFFLINE : OTHER;
    }
    return MISSING;
}
static void adb_control(const char *verb, const char *serial) {
    int fd = adb_request(verb, serial);
    if (fd >= 0) { char buf[65536]; (void)adb_frame(fd, buf); close(fd); }
}

static void watch_adb(const char *home, uint16_t srv, const char *phone, uint16_t port, const char *serial) {
    char err[128], buf[65536];
    int track = adb_request("track-devices", NULL);
    if (track < 0) return;
    static const int delays[] = {5, 15, 60};
    int wake = adb_wake_pipe(home, port, 1);
    int attempt = 0, was_up = 0;
    time_t due = 0;
    for (;;) {
        struct pollfd p[] = {{track, POLLIN, 0}, {wake, POLLIN, 0}};
        int timeout = due ? (int)difftime(due, time(NULL)) * 1000 : -1;
        int event = poll(p, 2, due && timeout < 0 ? 0 : timeout);
        if (event < 0 || (p[0].revents && !adb_frame(track, buf))) {
            ask_daemon(srv, phone, "disconnected", err, sizeof err, NULL, 0, 0);
            return;
        }
        int lock = adb_lock(home, "connect", LOCK_EX);
        if (lock < 0) return;
        struct stat st;
        if (fstat(3, &st) || st.st_size == 0) {
            ask_daemon(srv, phone, "disconnected", err, sizeof err, NULL, 0, 0);
            return;
        }
        // Coalesce route and relay notifications under the same gate as foreground connects.
        ssize_t hints = wake >= 0 ? read(wake, buf, sizeof buf) : 0;
        if (hints > 0 && memchr(buf, 'q', (size_t)hints)) return;
        int changed = hints > 0;
        enum link_state state = adb_state(serial);
        if (changed && state != CONNECTED && state != HANDSHAKE) {
            attempt = 0; due = time(NULL);
        }
        if (state == CONNECTED) {
            attempt = 0; due = 0;
            if (!was_up && ask_daemon(srv, phone, "connected", err, sizeof err, NULL, 0, 0) != port) return;
            was_up = 1;
        } else if (attempt > 3 && !due) {
            close(lock); continue;
        } else if (state == OTHER || state == LINK_ERROR || (!was_up && !due)) {
            ask_daemon(srv, phone, "disconnected", err, sizeof err, NULL, 0, 0);
            return;
        } else if (!due || time(NULL) >= due) {
            was_up = 0;
            if (attempt > 3) {
                ask_daemon(srv, phone, "disconnected", err, sizeof err, NULL, 0, 0);
                if (wake < 0) return;
                // No polling after the retry budget. A new route can still wake us.
                due = 0; close(lock); continue;
            }
            // Lookup only: explicit disconnect removes the listener and cancels recovery.
            uint16_t live = ask_daemon(srv, phone, "reconnecting", err, sizeof err, NULL, 0, 0);
            if ((live && live != port) || (!live && !strcmp(err, "relay closed"))) return;
            if (live && adb_state(serial) == OFFLINE) adb_control("disconnect", serial);
            if (live && adb_state(serial) == MISSING) adb_control("connect", serial);
            due = time(NULL) + (attempt < 3 ? delays[attempt] : 1);
            attempt++;
        }
        close(lock);
    }
}
#endif

// Hand off to the real adb. POSIX: exec (inherits stdio, exit code is adb's).
// Windows has no exec: spawn with quoted args, wait, forward the exit code.
static int run_adb(char **av) {
#ifdef _WIN32
    char cmdline[8192]; size_t o = 0;
    for (int i = 0; av[i]; i++) {
        char q[2048];
        int qn = bridge_win_quote_arg(av[i], q, sizeof q);
        if (qn < 0 || o + (size_t)qn + 2 >= sizeof cmdline) { fprintf(stderr, "adb: argument too long\n"); return 2; }
        if (o) cmdline[o++] = ' ';
        memcpy(cmdline + o, q, (size_t)qn); o += (size_t)qn;
    }
    cmdline[o] = '\0';
    // Resolve against PATH only, like the shell's `command adb`: a NULL app
    // name would try the exe dir and cwd first (a repo's adb.exe could shadow).
    char exe[MAX_PATH];
    const char *path = getenv("PATH");
    if (!path || !SearchPathA(path, "adb", ".exe", sizeof exe, exe, NULL)) {
        fprintf(stderr, "adb: not found in PATH (install Android platform-tools)\n");
        return 127;
    }
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION pi;
    if (!CreateProcessA(exe, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        fprintf(stderr, "adb: not found in PATH (install Android platform-tools)\n");
        return 127;
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return (int)code;
#else
    // With the user's key stored: our own adb server whose HOME holds it (see
    // adb_relay.h). The machine's key, if any, is offered too (old pairings).
    // No USB there: the machine's own server keeps its USB devices. A caller
    // that picks a server itself (ANDROID_ADB_SERVER_PORT=5037 adb …) gets it.
    char khome[1024], vend[1100];
    if (private_adb(khome, sizeof khome)) {
        // Wait only through an active repair, never through backoff or a shell command.
        // Numeric and bare disconnect bypass the daemon. Cancel the matching
        // watcher(s) before adb removes the transport, including during backoff.
        if (av[1] && !strcmp(av[1], "disconnect")) {
            int gate = adb_lock(khome, "connect", LOCK_EX);
            if (gate >= 0) {
                char pattern[1152]; glob_t files = {0};
                snprintf(pattern, sizeof pattern, "%s/127.0.0.1:*.lock", khome);
                if (!glob(pattern, 0, NULL, &files)) {
                    for (size_t i = 0; i < files.gl_pathc; i++) {
                        const char *path = files.gl_pathv[i];
                        const char *name = strrchr(path, '/') + 1;
                        if (av[2] && (strlen(av[2]) + 5 != strlen(name) || strncmp(name, av[2], strlen(av[2])))) continue;
                        int fd = open(path, O_WRONLY | O_NOFOLLOW | O_TRUNC);
                        if (fd >= 0) {
                            close(fd);
                            // Even a dormant watcher must observe the cancellation marker.
                            int wake = adb_wake_pipe(khome, (uint16_t)atoi(name + strlen("127.0.0.1:")), 0);
                            if (wake >= 0) { ssize_t sent = write(wake, "w", 1); (void)sent; close(wake); }
                        }
                    }
                }
                globfree(&files); close(gate);
            }
        } else if (av[1] && strcmp(av[1], "connect")) {
            int gate = adb_lock(khome, "connect", LOCK_SH);
            if (gate >= 0) close(gate);
        }
        const char *h = getenv("HOME");
        const char *uv = getenv("ADB_VENDOR_KEYS");
        if (h && snprintf(vend, sizeof vend, "%s/.android/adbkey%s%s", h, uv && *uv ? ":" : "", uv && *uv ? uv : "") < (int)sizeof vend)
            setenv("ADB_VENDOR_KEYS", vend, 1);   // a missing file is skipped by adb
        setenv("HOME", khome, 1);
        setenv("ANDROID_ADB_SERVER_PORT", ADB_KEY_SERVER_PORT, 1);
        setenv("ADB_USB", "0", 1);
    }
    // PATH lookup (empty entry = cwd) that skips this very file — our
    // ~/.todoforai/tools/bin/adb link, or any other link/hard link to it.
    struct stat self, st;
    int have_self = self_exe_stat(&self) == 0;
    const char *path = getenv("PATH");
    char cand[4200];
    for (const char *p = path ? path : ""; ; ) {
        const char *e = strchr(p, ':');
        int n = e ? (int)(e - p) : (int)strlen(p);
        if (snprintf(cand, sizeof cand, "%.*s/adb", n ? n : 1, n ? p : ".") < (int)sizeof cand
            && stat(cand, &st) == 0 && S_ISREG(st.st_mode) && access(cand, X_OK) == 0
            && !(have_self && st.st_dev == self.st_dev && st.st_ino == self.st_ino))
            execv(cand, av);   // returns only on failure → try the next entry
        if (!e) break;
        p = e + 1;
    }
    fprintf(stderr, "adb: not found in PATH (install Android platform-tools)\n");
    return 127;
#endif
}

#ifndef _WIN32
static int managed_connect(char **av, const char *home, uint16_t srv, const char *phone, uint16_t port) {
    int lock = adb_lock(home, "connect", LOCK_EX);
    if (lock < 0) return run_adb(av);
    if (adb_state(av[2]) == OFFLINE) adb_control("disconnect", av[2]);
    pid_t pid = fork();
    if (pid == 0) _exit(run_adb(av));
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) return 1;
    if (WEXITSTATUS(status)) return WEXITSTATUS(status);
    enum link_state state = adb_state(av[2]);
    for (int i = 0; i < 50 && (state == HANDSHAKE || state == OFFLINE); i++) {
        poll(NULL, 0, 100); state = adb_state(av[2]);
    }
    if (state != CONNECTED) {
        fprintf(stderr, "adb: %s not online\n", av[2]);
        ask_daemon(srv, phone, "disconnected", (char[128]){0}, 128, NULL, 0, 0);
        return 1;
    }
    int watcher = adb_lock(home, av[2], LOCK_EX | LOCK_NB);
    if (watcher >= 0 && fork() == 0) {
        setsid(); signal(SIGPIPE, SIG_IGN);
        // Don't keep the agent shell, pipes or other inherited fds open.
        dup2(watcher, 3);
        int sink = open("/dev/null", O_RDWR);
        if (sink < 0) _exit(1);
        for (int i = 0; i < 3; i++) dup2(sink, i);
#if defined(__linux__) && defined(SYS_close_range)
        if (syscall(SYS_close_range, 4, ~0U, 0) != 0)
#endif
        { long max = sysconf(_SC_OPEN_MAX); for (int fd = 4; fd < max; fd++) close(fd); }
        watch_adb(home, srv, phone, port, av[2]);
        char path[1100]; snprintf(path, sizeof path, "%s/%u.wake", home, port);
        unlink(path);
        _exit(0);
    }
    return 0;
}
#endif

int cmd_adb(int argc, char **argv) {
    // argv: [adb|__adb, verb, target, rest…]. Only the addressing verbs can name
    // a phone; everything else is the real adb, untouched.
    const char *verb = argc >= 2 ? argv[1] : "";
    if (strcmp(verb, "connect") && strcmp(verb, "pair") && strcmp(verb, "disconnect")) {
        argv[0] = "adb";   // argv is NULL-terminated (main's, or main's + 1)
        return run_adb(argv);
    }
    char *target = argc >= 3 ? argv[2] : NULL;
    char *exec_argv[64];
    int ea = 0;
    exec_argv[ea++] = "adb";
    exec_argv[ea++] = (char *)verb;
    char hostport[64];
    if (target && !looks_like_hostport(target)) {
        // "<phone>" — connect uses adbd's connect port, pair its pairing port.
        const char *pspec = strcmp(verb, "pair") == 0 ? "pair" : "connect";
        if (strlen(target) >= 64) { fprintf(stderr, "adb %s: phone name too long\n", verb); return 1; }
        // This run's own daemon first: the fixed port may belong to another
        // bridge on this host (another account, a --network host container).
        uint16_t srv = IDENTITY_SERVER_PORT;
        const char *api = getenv("TODOFORAI_API_URL");
        const char *own = getenv("TODOFORAI_CDP_LOCAL_PORT");
        long ownp = own ? strtol(own, NULL, 10) : 0;
        if (ownp > 0 && ownp <= 65535) srv = (uint16_t)ownp;
        else if (api && (strstr(api, "localhost") || strstr(api, "127.0.0.1"))) srv = IDENTITY_SERVER_PORT_LOCAL;
        char err[256], last[192] = "";
        if (strcmp(verb, "disconnect") == 0) {
            // Drop the relay listener; the real adb forgets 127.0.0.1:<port>.
            uint16_t port = ask_daemon(srv, target, pspec, err, sizeof err, NULL, 0, 1);
            if (!port) { fprintf(stderr, "adb disconnect %s: %s\n", target, err); return 1; }
            snprintf(hostport, sizeof hostport, "127.0.0.1:%u", port);
            exec_argv[ea++] = hostport;
            exec_argv[ea] = NULL;
            return run_adb(exec_argv);
        }
        uint16_t port = ask_daemon(srv, target, pspec, err, sizeof err, NULL, 0, 0);
        if (!port) { fprintf(stderr, "adb %s %s: %s\n", verb, target, err); return 1; }
        if (probe_refused(port)) {
            if (ask_daemon(srv, target, pspec, err, sizeof err, last, sizeof last, 0))
                fprintf(stderr, "adb %s %s: %s\n", verb, target, last[0] ? last : "phone did not answer");
            else
                fprintf(stderr, "adb %s %s: phone did not answer\n", verb, target);
            return 1;
        }
        snprintf(hostport, sizeof hostport, "127.0.0.1:%u", port);
        exec_argv[ea++] = hostport;
#ifndef _WIN32
        char home[1024];
        if (!strcmp(verb, "connect") && argc == 3 && private_adb(home, sizeof home)) {
            exec_argv[ea] = NULL;
            return managed_connect(exec_argv, home, srv, target, port);
        }
#endif
        for (int i = 3; i < argc && ea < 62; i++) exec_argv[ea++] = argv[i];
    } else {
        for (int i = 2; i < argc && ea < 62; i++) exec_argv[ea++] = argv[i];
    }
    exec_argv[ea] = NULL;
    return run_adb(exec_argv);
}
