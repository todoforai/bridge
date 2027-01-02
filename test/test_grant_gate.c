// The grant gate inside the daemon (grant.h): with trusted keys in enforce
// mode a backend frame is refused in the shape its caller waits on, a grant
// frame opens the gate, log mode only reports, and local runs never need one.
//
// Includes main.c (Noise send shimmed, entry renamed). Run: make test-grant-gate
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

static char g_last[2048];
static int test_capture(const char *json, size_t len) {
    snprintf(g_last, sizeof g_last, "%.*s", (int)len, json);
    return 0;
}
#define noise_ws_send bridge_test_noise_send
#define bridge_main bridge_main_unused
#include "../main.c"
#undef main
#include "ed25519/monocypher-ed25519.h"

int bridge_test_noise_send(noise_ws_t *n, ws_t *w, const uint8_t *pt, size_t pt_len) {
    (void)n; (void)w;
    return test_capture((const char *)pt, pt_len);
}

static int fails;
#define CHECK(c, l) do { int ok_ = (c); printf("  %-58s %s\n", l, ok_ ? "ok" : "FAIL"); if (!ok_) { fails++; printf("    last: %s\n", g_last); } } while (0)

static void b64url(const uint8_t *in, size_t n, char *out, size_t cap) {
    size_t m = b64_encode(in, n, out, cap);
    while (m && out[m - 1] == '=') out[--m] = '\0';
    for (size_t i = 0; i < m; i++) out[i] = out[i] == '+' ? '-' : out[i] == '/' ? '_' : out[i];
}

static void feed(edge_t *e, const char *frame) { g_last[0] = '\0'; handle_command(e, frame, strlen(frame)); }
static int last_has(const char *s) { return strstr(g_last, s) != NULL; }

static const char *RUN_F   = "{\"type\":\"input\",\"sessionId\":\"00000000-0000-4000-8000-000000000000\",\"data\":\"\",\"requestId\":\"rq1\"}";
static const char *CALL_F  = "{\"type\":\"FUNCTION_CALL_REQUEST_AGENT\",\"payload\":{\"requestId\":\"rq2\",\"functionName\":\"nope\",\"args\":{}}}";
static const char *BLOCK_F = "{\"type\":\"run\",\"blockId\":\"b1\"}";   // no cmdB64: settles as MISSING_CMD once past the gate

int main(void) {
    char home[256] = "/tmp/bridge-gatetest.XXXXXX", dir[400], file[500], pub_s[64];
    if (!mkdtemp(home)) { perror("mkdtemp"); return 1; }
    setenv("HOME", home, 1); unsetenv("XDG_CONFIG_HOME");
    snprintf(dir, sizeof dir, "%s/.config", home); mkdir(dir, 0700);
    snprintf(dir, sizeof dir, "%s/.config/todoforai", home); mkdir(dir, 0700);
    snprintf(file, sizeof file, "%s/trusted-keys.json", dir);

    uint8_t seed[32], sk[64], pub[32], sig[64];
    memset(seed, 3, 32); crypto_ed25519_key_pair(sk, pub, seed);
    b64url(pub, 32, pub_s, sizeof pub_s);

    g_max_sessions = 2;
    edge_t *e = calloc(1, sizeof *e);
    e->sessions = calloc((size_t)g_max_sessions, sizeof *e->sessions);
    e->noise.handshake_done = 1;
    e->device_id = "dev_me";

    printf("off\n");
    bridge_grant_load();
    feed(e, BLOCK_F); CHECK(last_has("MISSING_CMD"), "no key file: frames pass as today");

    printf("enforce\n");
    { char *a[] = { "trust", "add", pub_s, "-y" }; cmd_trust(4, a); }
    { char *a[] = { "trust", "mode", "enforce" }; cmd_trust(3, a); }
    bridge_grant_load();
    feed(e, BLOCK_F); CHECK(last_has("GRANT_REQUIRED") && last_has("\"blockId\":\"b1\""), "run refused, names its block");
    feed(e, RUN_F);   CHECK(last_has("GRANT_REQUIRED") && last_has("\"requestId\":\"rq1\""), "input refused, names its request");
    feed(e, CALL_F);  CHECK(last_has("FUNCTION_CALL_RESULT_AGENT") && last_has("rq2") && last_has("\"success\":false"), "function call refused as a call result");
    feed(e, "{\"type\":\"input\",\"sessionId\":\"sess_1\",\"data\":\"eQ==\"}");
    CHECK(last_has("GRANT_REQUIRED") && last_has("\"sessionId\":\"sess_1\""), "resume input refused, names its session");
    feed(e, "{\"type\":\"preview:http_request\",\"payload\":{\"requestId\":\"prq1\",\"port\":3000,\"method\":\"GET\",\"path\":\"/\"}}");
    CHECK(last_has("GRANT_REQUIRED") && last_has("\"requestId\":\"prq1\""), "http preview refused, names its request");
    feed(e, "{\"type\":\"preview:tcp_open\",\"payload\":{\"streamId\":\"tcp_1\",\"port\":3000}}");
    CHECK(last_has("preview:tcp_opened") && last_has("tcp_1") && last_has("GRANT_REQUIRED"), "tcp preview refused as tcp_opened error");
    feed(e, "{\"type\":\"preview:ws_open\",\"payload\":{\"streamId\":\"ws_1\",\"port\":3000,\"path\":\"/\"}}");
    CHECK(last_has("preview:ws_opened") && last_has("ws_1") && last_has("GRANT_REQUIRED"), "ws preview refused as ws_opened error");
    feed(e, "{\"type\":\"ping\",\"requestId\":\"p\"}"); CHECK(last_has("pong"), "ping still answered");
    // Replies to a local client leave by its own socket, so ask the gate itself.
    e->local_now = 7; int local_ok = grant_gate(e, "run", 3, BLOCK_F, strlen(BLOCK_F), "b1", 2); e->local_now = 0;
    CHECK(local_ok == 1, "local run needs no grant");

    feed(e, "{\"type\":\"grant\",\"grant\":\"bogus.bogus\"}"); CHECK(last_has("GRANT_INVALID"), "bad grant answered GRANT_INVALID");
    feed(e, BLOCK_F); CHECK(last_has("GRANT_REQUIRED"), "and opens nothing");

    uint8_t h[64]; crypto_sha512(h, pub, 32);
    char payload[400], a[600], b[128], frame[1000];
    long long now = (long long)time(NULL);
    int n = snprintf(payload, sizeof payload,
        "{\"v\":1,\"jti\":\"grt_t\",\"kid\":\"key_%02x%02x%02x%02x%02x%02x\",\"devices\":[\"dev_me\"],\"iat\":%lld,\"exp\":%lld}",
        h[0], h[1], h[2], h[3], h[4], h[5], now, now + 2);
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    b64url((const uint8_t *)payload, (size_t)n, a, sizeof a); b64url(sig, 64, b, sizeof b);
    snprintf(frame, sizeof frame, "{\"type\":\"grant\",\"grant\":\"%s.%s\"}", a, b);
    feed(e, frame);   CHECK(g_last[0] == '\0', "valid grant accepted silently");
    feed(e, BLOCK_F); CHECK(last_has("MISSING_CMD"), "run passes the gate");
    feed(e, CALL_F);  CHECK(!last_has("trusted devices"), "function call passes the gate");
    sleep(3);
    feed(e, BLOCK_F); CHECK(last_has("GRANT_REQUIRED"), "refused again once the grant expired");

    printf("trust_list through gate\n");
    {
      uint8_t s2[32], sk2[64], pub2[32], h2[64];
      memset(s2, 55, 32); crypto_ed25519_key_pair(sk2, pub2, s2);
      crypto_sha512(h2, pub2, 32);
      char p1[64], p2[64], kid1[24], kid2[24];
      b64url(pub, 32, p1, sizeof p1); b64url(pub2, 32, p2, sizeof p2);
      snprintf(kid1, sizeof kid1, "key_%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5]);
      snprintf(kid2, sizeof kid2, "key_%02x%02x%02x%02x%02x%02x", h2[0], h2[1], h2[2], h2[3], h2[4], h2[5]);

      // Invalid trust_list answered TRUST_INVALID even without a live grant
      feed(e, "{\"type\":\"trust_list\",\"trustList\":\"bogus.bogus\"}");
      CHECK(last_has("TRUST_INVALID"), "bad trust_list answered TRUST_INVALID");

      // Valid trust_list signed by Phone 1 adds Phone 2 (without any live grant!)
      char tp[1024], ta[1500], tb[128], tf[2000];
      long long tnow = (long long)time(NULL);
      int tn = snprintf(tp, sizeof tp,
          "{\"v\":1,\"typ\":\"trust\",\"kid\":\"%s\",\"seq\":1,\"iat\":%lld,"
          "\"keys\":[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"p1\"},"
          "{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"p2\"}]}",
          kid1, tnow, p1, p2);
      crypto_ed25519_sign(sig, sk, (const uint8_t *)tp, (size_t)tn);
      b64url((const uint8_t *)tp, (size_t)tn, ta, sizeof ta); b64url(sig, 64, tb, sizeof tb);
      snprintf(tf, sizeof tf, "{\"type\":\"trust_list\",\"trustList\":\"%s.%s\"}", ta, tb);
      feed(e, tf); CHECK(g_last[0] == '\0', "valid trust_list accepted silently in enforce without live grant");

      // Now Phone 2 can grant and open the gate
      n = snprintf(payload, sizeof payload,
          "{\"v\":1,\"jti\":\"grt_p2\",\"kid\":\"%s\",\"devices\":[\"dev_me\"],\"iat\":%lld,\"exp\":%lld}",
          kid2, tnow, tnow + 60);
      crypto_ed25519_sign(sig, sk2, (const uint8_t *)payload, (size_t)n);
      b64url((const uint8_t *)payload, (size_t)n, a, sizeof a); b64url(sig, 64, b, sizeof b);
      snprintf(frame, sizeof frame, "{\"type\":\"grant\",\"grant\":\"%s.%s\"}", a, b);
      feed(e, frame); CHECK(g_last[0] == '\0', "grant from trust_list-added phone accepted");
      feed(e, BLOCK_F); CHECK(last_has("MISSING_CMD"), "run passes gate with new phone grant");

      // Phone 1 revokes Phone 2 via seq=2 → gate immediately re-closes!
      tn = snprintf(tp, sizeof tp,
          "{\"v\":1,\"typ\":\"trust\",\"kid\":\"%s\",\"seq\":2,\"iat\":%lld,"
          "\"keys\":[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"p1\"}],"
          "\"revoked\":[\"%s\"]}",
          kid1, tnow, p1, kid2);
      crypto_ed25519_sign(sig, sk, (const uint8_t *)tp, (size_t)tn);
      b64url((const uint8_t *)tp, (size_t)tn, ta, sizeof ta); b64url(sig, 64, tb, sizeof tb);
      snprintf(tf, sizeof tf, "{\"type\":\"trust_list\",\"trustList\":\"%s.%s\"}", ta, tb);
      feed(e, tf); CHECK(g_last[0] == '\0', "revoking trust_list seq=2 accepted");
      feed(e, BLOCK_F); CHECK(last_has("GRANT_REQUIRED"), "gate closes immediately when key revoked");
    }

    printf("log\n");
    { char *a2[] = { "trust", "mode", "log" }; cmd_trust(3, a2); }
    sleep(1);
    feed(e, BLOCK_F); CHECK(last_has("MISSING_CMD"), "log mode lets it through (picked up without restart)");

    printf("%s\n", fails ? "FAILED" : "all ok");
    return fails ? 1 : 0;
}
