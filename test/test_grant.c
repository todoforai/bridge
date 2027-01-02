// Signed grants: key file modes, token verification, the live-grant window,
// and the `trust` CLI. Runs under a scratch $HOME so real keys are untouched.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <sys/stat.h>

#include "grant.h"
#include "json.h"
#include "ed25519/monocypher-ed25519.h"

static int fails = 0;
#define CHECK(c, l) do { int ok_ = (c); printf("  %-58s %s\n", l, ok_ ? "ok" : "FAIL"); if (!ok_) fails++; } while (0)

static char cfg[700], keyfile[800];

static void b64url(const uint8_t *in, size_t n, char *out, size_t cap) {
    size_t m = b64_encode(in, n, out, cap);
    while (m && out[m - 1] == '=') out[--m] = '\0';
    for (size_t i = 0; i < m; i++) out[i] = out[i] == '+' ? '-' : out[i] == '/' ? '_' : out[i];
}

static void write_keys(const char *mode, const uint8_t pub[32]) {
    char p[64]; b64url(pub, 32, p, sizeof p);
    FILE *f = fopen(keyfile, "w");
    fprintf(f, "{\"mode\":\"%s\",\"keys\":[{\"kind\":\"mobile\",\"label\":\"t\",\"pub\":\"%s\"}]}", mode, p);
    fclose(f);
}

// kid as the bridge derives it, read back from `trust list`-free internals:
// sign a probe and let accept() tell us — simpler: recompute like grant.c.
static void kid_of(const uint8_t pub[32], char kid[24]) {
    uint8_t h[64]; crypto_sha512(h, pub, 32);
    snprintf(kid, 24, "key_%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5]);
}

static void mint(char *tok, size_t cap, const uint8_t sk[64], const char *kid, const char *jti,
                 const char *devices, long long iat, long long exp, int v) {
    char payload[512], a[800], b[128]; uint8_t sig[64];
    int n = snprintf(payload, sizeof payload, "{\"v\":%d,\"jti\":\"%s\",\"kid\":\"%s\",\"devices\":%s,\"iat\":%lld,\"exp\":%lld}",
                     v, jti, kid, devices, iat, exp);
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    b64url((const uint8_t *)payload, (size_t)n, a, sizeof a);
    b64url(sig, 64, b, sizeof b);
    snprintf(tok, cap, "%s.%s", a, b);
}

// A phone's word for another key, and a grant by that key carrying it.
static void mint_cert(char *tok, size_t cap, const uint8_t sk[64], const char *by, const uint8_t pub[32], const char *typ, long long iat, long long exp) {
    char payload[512], p[64], a[800], b[128]; uint8_t sig[64];
    b64url(pub, 32, p, sizeof p);
    int n = snprintf(payload, sizeof payload, "{\"v\":1,\"typ\":\"%s\",\"kid\":\"%s\",\"pub\":\"%s\",\"kind\":\"web\",\"iat\":%lld,\"exp\":%lld}", typ, by, p, iat, exp);
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    b64url((const uint8_t *)payload, (size_t)n, a, sizeof a); b64url(sig, 64, b, sizeof b);
    snprintf(tok, cap, "%s.%s", a, b);
}
static void mint_with(char *tok, size_t cap, const uint8_t sk[64], const char *kid, const char *cert, long long iat) {
    char payload[1500], a[2100], b[128]; uint8_t sig[64];
    int n = snprintf(payload, sizeof payload, "{\"v\":1,\"jti\":\"c1\",\"kid\":\"%s\",\"cert\":\"%s\",\"devices\":[\"dev_me\"],\"iat\":%lld,\"exp\":%lld}", kid, cert, iat, iat + 600);
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    b64url((const uint8_t *)payload, (size_t)n, a, sizeof a); b64url(sig, 64, b, sizeof b);
    snprintf(tok, cap, "%s.%s", a, b);
}
static void mint_trust(char *tok, size_t cap, const uint8_t sk[64], const char *kid,
                       long long seq, long long iat, const char *keys_json, const char *revoked_json) {
    char payload[4096], a[6000], b[128]; uint8_t sig[64];
    int n = revoked_json
        ? snprintf(payload, sizeof payload,
                   "{\"v\":1,\"typ\":\"trust\",\"kid\":\"%s\",\"seq\":%lld,\"iat\":%lld,\"keys\":%s,\"revoked\":%s}",
                   kid, seq, iat, keys_json, revoked_json)
        : snprintf(payload, sizeof payload,
                   "{\"v\":1,\"typ\":\"trust\",\"kid\":\"%s\",\"seq\":%lld,\"iat\":%lld,\"keys\":%s}",
                   kid, seq, iat, keys_json);
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    b64url((const uint8_t *)payload, (size_t)n, a, sizeof a); b64url(sig, 64, b, sizeof b);
    snprintf(tok, cap, "%s.%s", a, b);
}
#define ACCEPT(t, now) bridge_grant_accept((t), strlen(t), "dev_me", (now))

#define PAIR_VEC_COMMIT "f702cdf1bf72bebee09fbe0127e88241b370d9f38fdb3056dc273d03af6eeeae"
#define PAIR_VEC_CODE   "7TRHRSRZ"

int main(void) {
    char t[512];
    snprintf(t, sizeof t, "/tmp/bridge-granttest.XXXXXX");
    if (!mkdtemp(t)) { perror("mkdtemp"); return 1; }
    setenv("HOME", t, 1); unsetenv("XDG_CONFIG_HOME");
    snprintf(cfg, sizeof cfg, "%s/.config", t); mkdir(cfg, 0700);
    snprintf(cfg, sizeof cfg, "%s/.config/todoforai", t); mkdir(cfg, 0700);
    snprintf(keyfile, sizeof keyfile, "%s/trusted-keys.json", cfg);

    uint8_t seed[32], sk[64], pub[32], sk2[64], pub2[32];
    memset(seed, 7, 32); crypto_ed25519_key_pair(sk, pub, seed);
    memset(seed, 9, 32); crypto_ed25519_key_pair(sk2, pub2, seed);
    char kid[24], kid2[24]; kid_of(pub, kid); kid_of(pub2, kid2);
    char tok[2048];
    const long long NOW = 2000000000;

    printf("RFC 8032 test vector 1\n");
    {   // empty message, from the RFC: proves this is real Ed25519 (SHA-512), not Monocypher's BLAKE2b EdDSA
        static const uint8_t P[32] = {0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
                                      0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
        static const uint8_t S[64] = {0xe5,0x56,0x43,0x00,0xc3,0x60,0xac,0x72,0x90,0x86,0xe2,0xcc,0x80,0x6e,0x82,0x8a,
                                      0x84,0x87,0x7f,0x1e,0xb8,0xe5,0xd9,0x74,0xd8,0x73,0xe0,0x65,0x22,0x49,0x01,0x55,
                                      0x5f,0xb8,0x82,0x15,0x90,0xa3,0x3b,0xac,0xc6,0x1e,0x39,0x70,0x1c,0xf9,0xb4,0x6b,
                                      0xd2,0x5b,0xf5,0xf0,0x59,0x5b,0xbe,0x24,0x65,0x51,0x41,0x43,0x8e,0x7a,0x10,0x0b};
        CHECK(crypto_ed25519_check(S, P, (const uint8_t *)"", 0) == 0, "RFC signature verifies");
        CHECK(crypto_ed25519_check(S, P, (const uint8_t *)"x", 1) != 0, "other message does not");
    }

    printf("modes\n");
    bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_OFF, "no file: off");
    write_keys("log", pub); bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_LOG && !bridge_grant_err()[0], "log");
    write_keys("enforce", pub); bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_ENFORCE, "enforce");
    { FILE *f = fopen(keyfile, "w"); fputs("{\"mode\":\"enforce\",\"keys\":[{\"pub\":\"short\"}]}", f); fclose(f); }
    bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_ENFORCE && bridge_grant_err()[0], "bad key entry: enforce, no keys, reason set");
    { FILE *f = fopen(keyfile, "w"); fputs("{\"mode\":\"off\",\"keys\":[]}", f); fclose(f); }
    bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_ENFORCE && bridge_grant_err()[0], "unknown mode fails closed");

    printf("gated frame types\n");
    #define G(s) bridge_grant_gated(s, strlen(s))
    CHECK(G("run") && G("input") && G("FUNCTION_CALL_REQUEST_AGENT"), "run, input, function call");
    CHECK(G("cloud_ssh_offer") && G("adb:data") && G("preview:tcp_open") && G("keep_awake"), "cloud ssh, adb, preview, keep_awake");
    CHECK(G("something_new"), "a type nobody classified is gated");
    CHECK(!G("ping") && !G("grant") && !G("detach") && !G("task_kill") && !G("task_list") &&
          !G("shell:data") && !G("cdp_local_result") && !G("subagent_token"), "exempt list");

    printf("tokens\n");
    write_keys("enforce", pub); bridge_grant_load();
    CHECK(!bridge_grant_live(NOW), "nothing live at start");
    mint(tok, sizeof tok, sk, kid, "grt_1", "[\"dev_other\",\"dev_me\"]", NOW, NOW + 600, 1);
    { char bad[2048]; snprintf(bad, sizeof bad, "%s", tok); bad[5] = bad[5] == 'A' ? 'B' : 'A';
      CHECK(ACCEPT(bad, NOW) != NULL, "tampered payload refused"); }
    { char bad[2048]; snprintf(bad, sizeof bad, "%s", tok); size_t l = strlen(bad); bad[l - 2] = bad[l - 2] == 'A' ? 'B' : 'A';
      CHECK(ACCEPT(bad, NOW) != NULL, "tampered signature refused"); }
    CHECK(ACCEPT("nodot", NOW) != NULL && ACCEPT("", NOW) != NULL, "malformed refused");
    CHECK(!bridge_grant_live(NOW), "refusals leave nothing live");
    CHECK(ACCEPT(tok, NOW) == NULL, "valid grant accepted");
    CHECK(bridge_grant_live(NOW + 599) && !bridge_grant_live(NOW + 600), "live until exp, not after");
    CHECK(ACCEPT(tok, NOW + 600) != NULL, "expired refused");

    mint(tok, sizeof tok, sk2, kid2, "grt_2", "[\"dev_me\"]", NOW, NOW + 600, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "untrusted key refused");
    mint(tok, sizeof tok, sk2, kid, "grt_3", "[\"dev_me\"]", NOW, NOW + 600, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "other key claiming a trusted kid refused");
    mint(tok, sizeof tok, sk, kid, "grt_4", "[\"dev_other\"]", NOW, NOW + 600, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "other machines' grant refused");
    mint(tok, sizeof tok, sk, kid, "grt_5", "[\"dev_me\"]", NOW, NOW + GRANT_MAX_TTL_S + 1, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "longer than 24 h refused");
    mint(tok, sizeof tok, sk, kid, "grt_6", "[\"dev_me\"]", NOW + 3600, NOW + 7200, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "future-dated refused");
    mint(tok, sizeof tok, sk, kid, "grt_8", "[\"dev_me\"]", -9223372036854775807LL, NOW + 600, 1);
    CHECK(ACCEPT(tok, NOW) != NULL, "absurd iat refused without overflow");
    mint(tok, sizeof tok, sk, kid, "grt_7", "[\"dev_me\"]", NOW, NOW + 600, 2);
    CHECK(ACCEPT(tok, NOW) != NULL, "unknown version refused");

    printf("many grants\n");
    for (int i = 0; i < GRANT_MAX_LIVE + 4; i++) {
        char jti[32]; snprintf(jti, sizeof jti, "grt_m%d", i);
        mint(tok, sizeof tok, sk, kid, jti, "[\"dev_me\"]", NOW, NOW + 1000 + i, 1);
        if (ACCEPT(tok, NOW) != NULL) fails++;
    }
    CHECK(bridge_grant_live(NOW + 1000 + GRANT_MAX_LIVE + 2), "full table keeps the longest-lived");

    printf("key removed while a grant is live\n");
    write_keys("enforce", pub2);
    CHECK(!bridge_grant_live(NOW + 2), "grant dies with its key, no restart");

    printf("trust CLI\n");
    remove(keyfile);
    char p[64]; b64url(pub, 32, p, sizeof p);
    { char *a[] = { "trust", "add", p, "--kind", "web", "--label", "Chrome \"x\"", "-y" }; CHECK(cmd_trust(8, a) == 0, "add"); }
    bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_LOG && !bridge_grant_err()[0], "first key starts in log mode");
    { char *a[] = { "trust", "mode", "enforce" }; CHECK(cmd_trust(3, a) == 0, "mode enforce"); }
    mint(tok, sizeof tok, sk, kid, "grt_c", "[\"dev_me\"]", NOW, NOW + 600, 1);
    bridge_grant_load();
    CHECK(bridge_grant_mode() == GRANT_ENFORCE && ACCEPT(tok, NOW) == NULL, "CLI-added key verifies a grant");
    { char *a[] = { "trust", "add", "not-a-key", "-y" }; CHECK(cmd_trust(4, a) == 2, "bad pubkey refused"); }
    { char *a[] = { "trust", "remove", kid }; CHECK(cmd_trust(3, a) == 0, "remove"); }
    { char *a[] = { "trust", "mode", "log" }; cmd_trust(3, a); }
    { char *a[] = { "trust", "mode", "enforce" }; CHECK(cmd_trust(3, a) == 1, "enforce without keys refused"); }

    // A grant exactly as the phone app signs it (mobile src/lib/grantCrypto.test.ts holds the same token).
    { char *a[] = { "trust", "add", "ebVWLo_mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ", "-y" }; cmd_trust(4, a); }
    bridge_grant_load();
    CHECK(ACCEPT("eyJ2IjoxLCJqdGkiOiJncnRfcGhvbmUiLCJraWQiOiJrZXlfN2I2YTE0MDVlNDdiIiwiZGV2aWNlcyI6WyJkZXZfbWUiXSwiaWF0IjoxODAwMDAwMDAwLCJleHAiOjE4MDAwODY0MDB9.TCEttGOgPtdmwzUiDtidr2i3r5c-XXqB8hC4_sC3StUl_jtzxr-5c_TwZga_52wbWP1qR5k6ymYHLt0MjjieCg", 1800000000) == NULL, "a grant signed by the phone app verifies");
    CHECK(ACCEPT("eyJ2IjoxLCJqdGkiOiJncnRfd2ViIiwia2lkIjoia2V5XzZlNWUzNmE5NjMzYiIsImNlcnQiOiJleUoySWpveExDSjBlWEFpT2lKclpYa2lMQ0pyYVdRaU9pSnJaWGxmTjJJMllURTBNRFZsTkRkaUlpd2ljSFZpSWpvaU1tbHVjRmQzVEdkRVgyOVdXa1prTVMxNE1ISnZhVXRvYkVSUFZqZHhRbkpzVDB4QlZqZGxMV0ZrUVNJc0ltdHBibVFpT2lKM1pXSWlMQ0pwWVhRaU9qRTRNREF3TURBd01EQXNJbVY0Y0NJNk1UZ3dOemMzTmpBd01IMC5VVWI3UkhPRW9WUU42Skp1NTMwd3JzQlMwYzBKSno1VWJWUHJyMEhoM0ljVUNTeEk2RXRNRGF1NHBvX0FtMXR6aXNDSnFyV1gwbTdSdXNSNTE0X1VEdyIsImRldmljZXMiOlsiZGV2X21lIl0sImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODAwMDg2NDAwfQ.IkV2AGXPK6_3eANZ5fxvyHCflK4zOV3fT_gv9ZEPG9XsrK4hV1Xtn51c0M_OzFKNTLx9N5czZigWeiOmcCQWCQ", 1800000000) == NULL, "and one by a browser it vouches for");

    { // A tfa-wait check exactly as the phone app signs it and the backend sends it.
      static const char F[] = "{\"type\":\"run\",\"blockId\":\"b\",\"cmdB64\":\"%s\",\"order\":\"%s\"}";
      static const char C[] = "bz0kKG1rdGVtcCk7IGU9JChta3RlbXApOyAoCmVjaG8gaGkKKSA8Ii9kZXYvbnVsbCIgPiIkbyIgMj4iJGUiOyByYz0kPzsgY2F0ICIkbyI7IGVjaG87IGVjaG8gX19URkFfV0FUQ0hfNDNmNDM5NzhjYmFhMDIxN19fOyB0YWlsIC1jIDE1MDAgIiRlIjsgcm0gLWYgIiRvIiAiJGUiOyBleGl0ICRyYw==";
      static const char O[] = "eyJ2IjoyLCJ0eXAiOiJjbWQiLCJqdGkiOiJjbWRfcGhvbmUiLCJraWQiOiJrZXlfN2I2YTE0MDVlNDdiIiwiZGV2aWNlcyI6WyJkZXZfbWUiXSwiY21kIjoiNjFhYWMzOTkwMTdmY2E2ZGU1MTdmMDIzMjY0NTNmMTVjMjFmZDgwNDBhZWQ1ZTY3MDM2NjY4ZTFmYTcyMjU3YyIsImlhdCI6MTgwMDAwMDAwMCwiZXhwIjoxODAyNTkyMDAwfQ.hywkqiLQm0tYWVkhz1TA4ImfHnKDwFy2pzSm7f9kEmGYAWhg1t_R5Uq5cWw3Jmcpa3W69GjWR_wzkd8tNfi6AA";
      char f[2000]; int n = snprintf(f, sizeof f, F, C, O);
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", 1800000000 + 29 * 86400) == NULL, "a check signed by the phone app runs on day 29");
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", 1800000000 + 30 * 86400) != NULL, "and not on day 30");
      n = snprintf(f, sizeof f, F, "ZWNobyBoaQ==", O);
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", 1800000000) != NULL, "nor does its bare command"); }

    printf("the machine's own word for a check\n");
    { static const char F[] = "{\"type\":\"run\",\"blockId\":\"b\",\"cmdB64\":\"%s\",\"order\":\"%s\"}";
      // wrapCheck('echo hi') as the backend sends it (above): the shim must sign those very bytes.
      static const char C[] = "bz0kKG1rdGVtcCk7IGU9JChta3RlbXApOyAoCmVjaG8gaGkKKSA8Ii9kZXYvbnVsbCIgPiIkbyIgMj4iJGUiOyByYz0kPzsgY2F0ICIkbyI7IGVjaG87IGVjaG8gX19URkFfV0FUQ0hfNDNmNDM5NzhjYmFhMDIxN19fOyB0YWlsIC1jIDE1MDAgIiRlIjsgcm0gLWYgIiRvIiAiJGUiOyBleGl0ICRyYw==";
      const long long T = 1900000000; char tok[GRANT_MAX_TOKEN], f[3000], keypath[900], khex[80] = ""; int n;
      snprintf(keypath, sizeof keypath, "%s/check-key", cfg);
      remove(keyfile);
      CHECK(bridge_check_sign("echo hi", "dev_me", T, tok, sizeof tok) != NULL, "gate off: nothing is signed");
      { FILE *k = fopen(keypath, "r"); CHECK(k == NULL, "and no key is made"); if (k) fclose(k); }
      { FILE *k = fopen(keyfile, "w"); fputs("{\"mode\":\"enforce\",\"keys\":[]}", k); fclose(k); }
      CHECK(bridge_check_sign("echo hi", "dev_me", T, tok, sizeof tok) == NULL, "a check typed here is signed");
      n = snprintf(f, sizeof f, F, C, tok);
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 1) == NULL, "and runs as the backend sends it");
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 29 * 86400) == NULL, "still on day 29");
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 30 * 86400) != NULL, "not on day 30");
      CHECK(bridge_order_check(f, (size_t)n, "dev_other", T + 2) != NULL, "not on another machine");
      n = snprintf(f, sizeof f, F, "ZWNobyBoaQ==", tok);
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 3) != NULL, "another command does not");
      // The same key signs a grant: it must open nothing.
      { FILE *k = fopen(keypath, "r"); CHECK(k && fread(khex, 1, 64, k) == 64, "the key is kept beside the key file"); if (k) fclose(k); }
      { uint8_t sd[32], sks[64], pubs[32]; char kids[24], g[1200];
        for (int i = 0; i < 32; i++) { unsigned b = 0; sscanf(khex + 2 * i, "%2x", &b); sd[i] = (uint8_t)b; }
        crypto_ed25519_key_pair(sks, pubs, sd); kid_of(pubs, kids);
        mint(g, sizeof g, sks, kids, "self", "[\"dev_me\"]", T + 4, T + 604, 1);
        CHECK(ACCEPT(g, T + 4) != NULL, "its key signs no grant"); }
      char again[GRANT_MAX_TOKEN];
      CHECK(bridge_check_sign("echo hi", "dev_me", T, again, sizeof again) == NULL && strcmp(again, tok), "a second signature is its own token");
      n = snprintf(f, sizeof f, F, C, tok);
      { FILE *k = fopen(keyfile, "w"); fputs("{broken", k); fclose(k); }
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 5) != NULL, "unusable key file: its checks stop");
      CHECK(bridge_check_sign("echo hi", "dev_me", T + 5, again, sizeof again) != NULL, "and it signs none");
      { FILE *k = fopen(keyfile, "w"); fputs("{\"mode\":\"enforce\",\"keys\":[]}", k); fclose(k); }
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 6) == NULL, "key file mended: they run again");
      remove(keypath);
      CHECK(bridge_order_check(f, (size_t)n, "dev_me", T + 7) != NULL, "key gone: its checks stop");
      remove(keyfile); }

    printf("a device the phone vouches for\n");
    { const long long T = 2100000000, DAY = 86400; char cert[1000], g[3000];
      uint8_t sk3[64], pub3[32]; char kid3[24]; memset(seed, 11, 32); crypto_ed25519_key_pair(sk3, pub3, seed); kid_of(pub3, kid3);
      write_keys("enforce", pub);
      mint_cert(cert, sizeof cert, sk, kid, pub2, "key", T, T + 300);
      mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(g, T) == NULL && bridge_grant_live(T + 299), "its grant is accepted");
      CHECK(!bridge_grant_live(T + 300), "and ends with the cert, not after");
      CHECK(ACCEPT(g, T + 300) != NULL, "expired cert");
      mint_with(g, sizeof g, sk3, kid3, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "cert of another key");
      mint_with(g, sizeof g, sk3, kid2, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "right cert, signed by another key");
      mint_cert(cert, sizeof cert, sk3, kid, pub2, "key", T, T + 300); mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "cert forged in the phone's name");
      mint_cert(cert, sizeof cert, sk2, kid2, pub3, "key", T, T + 300); mint_with(g, sizeof g, sk3, kid3, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "a vouched key vouches for nobody");
      mint_cert(cert, sizeof cert, sk, kid, pub2, "key", T, T + 91 * DAY); mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "cert longer than 90 days");
      mint_cert(cert, sizeof cert, sk, kid, pub2, "x", T, T + 300); mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(g, T) != NULL, "another signed statement is no cert");
      mint_cert(cert, sizeof cert, sk, kid, pub2, "key", T, T + DAY); mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(cert, T) != NULL, "a cert is no grant");
      CHECK(ACCEPT(g, T) == NULL, "accepted again");
      write_keys("enforce", pub3);
      CHECK(!bridge_grant_live(T + 2), "ends when the phone is removed");
      // A browser in the key file is trusted for itself only.
      FILE *f = fopen(keyfile, "w"); char p[64]; b64url(pub, 32, p, sizeof p);
      fprintf(f, "{\"mode\":\"enforce\",\"keys\":[{\"kind\":\"web\",\"label\":\"t\",\"pub\":\"%s\"}]}", p); fclose(f);
      CHECK(ACCEPT(g, T + 4) != NULL, "only a phone vouches"); }

    // Pairing: fixed vector, the same one the phone's test uses.
    { uint8_t nb[16], np[16], pub[32], c[32]; char code[PAIR_CODE + 1], other[PAIR_CODE + 1], hex[65];
      for (int i = 0; i < 16; i++) { nb[i] = (uint8_t)i; np[i] = (uint8_t)(0xf0 + i); }
      for (int i = 0; i < 32; i++) pub[i] = (uint8_t)(0x40 + i);
      bridge_pair_commit(nb, c);
      for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", c[i]);
      bridge_pair_code("dev_me", "mobile", pub, nb, np, code);
      printf("  pair vector: commit %s code %s\n", hex, code);
      CHECK(!strcmp(hex, PAIR_VEC_COMMIT) && !strcmp(code, PAIR_VEC_CODE), "pairing vector");
      pub[0] ^= 1; bridge_pair_code("dev_me", "mobile", pub, nb, np, other); pub[0] ^= 1;
      CHECK(strcmp(code, other), "another key, another code");
      bridge_pair_code("dev_me", "web", pub, nb, np, other);
      CHECK(strcmp(code, other), "another kind, another code"); }


    printf("signed trust list (backend-delivered)\n");
    {
      uint8_t s3[32], sk3[64], pub3[32], s4[32], sk4[64], pub4[32];
      memset(s3, 21, 32); crypto_ed25519_key_pair(sk3, pub3, s3);
      memset(s4, 22, 32); crypto_ed25519_key_pair(sk4, pub4, s4);
      char kid3[24], kid4[24], p1[64], p2[64], p3[64], p4[64];
      kid_of(pub3, kid3); kid_of(pub4, kid4);
      b64url(pub, 32, p1, sizeof p1);
      b64url(pub2, 32, p2, sizeof p2);
      b64url(pub3, 32, p3, sizeof p3);
      b64url(pub4, 32, p4, sizeof p4);
      char tl[8192], keys_j[1024], rev_j[256], cert[1024], g[2048];
      const long long T = NOW + 50000;

      // 1. Refused when GRANT_OFF (cannot bootstrap from wire)
      unlink(keyfile);
      bridge_grant_load();
      snprintf(keys_j, sizeof keys_j, "[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"Phone 1\"}]", p1);
      mint_trust(tl, sizeof tl, sk, kid, 1, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "refused when off (cannot bootstrap from wire)");
      CHECK(bridge_grant_mode() == GRANT_OFF, "remains off after refused bootstrap");

      // 2. Pair Phone 1 locally in enforce mode
      write_keys("enforce", pub);
      bridge_grant_load();
      CHECK(bridge_grant_mode() == GRANT_ENFORCE, "starts in enforce");

      // 3. Refused if signed by unknown key or claiming phone kid with wrong key
      mint_trust(tl, sizeof tl, sk3, kid3, 1, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "unknown signer refused");
      mint_trust(tl, sizeof tl, sk3, kid, 1, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "forged signature refused");

      // 4. Web key in file cannot sign trust list (mobile only)
      { FILE *f = fopen(keyfile, "w");
        fprintf(f, "{\"mode\":\"enforce\",\"keys\":[{\"kind\":\"web\",\"label\":\"w\",\"pub\":\"%s\"}]}", p2);
        fclose(f);
        bridge_grant_load();
        mint_trust(tl, sizeof tl, sk2, kid2, 1, T, keys_j, NULL);
        CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "non-mobile key cannot sign trust list");
      }

      // Restore Phone 1 in enforce mode
      write_keys("enforce", pub);
      bridge_grant_load();

      // 5. Adds keys, keeps the local ones
      CHECK(bridge_grant_trust(pub4, "desktop", "local") == NULL, "a key trusted locally");
      snprintf(keys_j, sizeof keys_j, "[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"Phone 2\"}]", p3);
      mint_trust(tl, sizeof tl, sk, kid, 5000, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL, "first list applies at any seq");
      CHECK(bridge_grant_mode() == GRANT_ENFORCE, "mode kept");
      bridge_grant_load();
      mint(g, sizeof g, sk4, kid4, "g_l", "[\"dev_me\"]", T, T + 600, 1);
      CHECK(ACCEPT(g, T) == NULL, "the local key stays");
      mint(g, sizeof g, sk3, kid3, "g_p2", "[\"dev_me\"]", T, T + 600, 1);
      CHECK(ACCEPT(g, T) == NULL, "the added phone can grant");
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL, "resent: nothing new");

      // 6. Every phone counts for itself; revocations add up
      mint_cert(cert, sizeof cert, sk, kid, pub2, "key", T, T + 3600);
      mint_with(g, sizeof g, sk2, kid2, cert, T);
      CHECK(ACCEPT(g, T) == NULL, "vouched browser accepted before");
      snprintf(rev_j, sizeof rev_j, "[\"%s\"]", kid2);
      mint_trust(tl, sizeof tl, sk3, kid3, 1, T, "[]", rev_j);
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL, "phone 2's first list applies below phone 1's seq");
      mint_with(g, sizeof g, sk2, kid2, cert, T + 1);
      CHECK(ACCEPT(g, T + 1) != NULL, "revoked browser refused with a valid cert");
      snprintf(keys_j, sizeof keys_j, "[{\"pub\":\"%s\",\"kind\":\"web\",\"label\":\"b\"}]", p2);
      mint_trust(tl, sizeof tl, sk, kid, 5001, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "a list adds phones only");
      snprintf(keys_j, sizeof keys_j, "[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"b\"}]", p2);
      mint_trust(tl, sizeof tl, sk, kid, 5001, T, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL && ACCEPT(g, T + 1) != NULL, "another phone's later list does not undo it");
      CHECK(bridge_grant_trust(pub2, "web", "Revoked") != NULL, "nor does trusting it again");

      // 7. A phone ahead of this machine: its grants wait for the list
      char pay[600], pa[900], pb[100]; uint8_t sg[64];
      #define LAG(sk_, kid_, trust_) do { \
          int pn = snprintf(pay, sizeof pay, "{\"v\":1,\"jti\":\"lag\",\"kid\":\"%s\",\"devices\":[\"dev_me\"],\"trust\":%s,\"iat\":%lld,\"exp\":%lld}", kid_, trust_, T, T + 600); \
          crypto_ed25519_sign(sg, sk_, (const uint8_t *)pay, (size_t)pn); \
          b64url((const uint8_t *)pay, (size_t)pn, pa, sizeof pa); b64url(sg, 64, pb, sizeof pb); \
          snprintf(g, sizeof g, "%s.%s", pa, pb); } while (0)
      LAG(sk3, kid3, "1"); CHECK(ACCEPT(g, T) == NULL, "grant naming the applied list accepted");
      LAG(sk3, kid3, "2"); CHECK(ACCEPT(g, T) != NULL, "grant naming a list that was held back refused");
      LAG(sk3, kid3, "\"x\""); CHECK(ACCEPT(g, T) != NULL, "bad \"trust\" refused");

      // 8. Revoking ends live grants at once, also of a key trusted locally
      snprintf(rev_j, sizeof rev_j, "[\"%s\",\"%s\"]", kid4, kid);
      bridge_grant_live(T + 2000);
      mint(g, sizeof g, sk4, kid4, "g_d", "[\"dev_me\"]", T + 2000, T + 2600, 1);
      CHECK(ACCEPT(g, T + 2000) == NULL && bridge_grant_live(T + 2000), "live before");
      mint_trust(tl, sizeof tl, sk3, kid3, 2, T + 2000, "[]", rev_j);
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL && !bridge_grant_live(T + 2000), "gone with the revocation");
      mint_trust(tl, sizeof tl, sk, kid, 5002, T + 2000, "[]", NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "a revoked phone signs no more lists");

      // 9. All or nothing
      snprintf(rev_j, sizeof rev_j, "[\"key_000000000001\",\"%s\"]", kid3);
      mint_trust(tl, sizeof tl, sk3, kid3, 3, T + 2001, "[]", rev_j);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "a phone cannot revoke itself");
      mint_trust(tl, sizeof tl, sk3, kid3, 3, T + 2001, "[{\"pub\":\"x\"}]", "[\"key_000000000001\"]");
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "bad key entry refused");
      { FILE *f = fopen(keyfile, "r"); char fb[4096]; size_t fn = fread(fb, 1, sizeof fb - 1, f); fb[fn] = 0; fclose(f);
        CHECK(!strstr(fb, "key_000000000001"), "a refused list changes nothing"); }
      LAG(sk3, kid3, "2"); CHECK(ACCEPT(g, T + 1) == NULL, "and the phone still works");

      // 10. CLI and daemon writing at once lose nothing
      if (fork() == 0) { freopen("/dev/null", "w", stdout);
          for (int i = 0; i < 20; i++) { uint8_t pk[32]; memset(pk, 100 + i, 32); if (bridge_grant_trust(pk, "cli", "c")) _exit(1); } _exit(0); }
      int bad = 0;
      for (int i = 0; i < 20; i++) { snprintf(rev_j, sizeof rev_j, "[\"key_0000000001%02d\"]", i);
          mint_trust(tl, sizeof tl, sk3, kid3, 10 + i, T + 2002, "[]", rev_j); bad += bridge_trust_apply(tl, strlen(tl)) != NULL; }
      int st = 1; wait(&st); bridge_grant_load();
      { FILE *f = fopen(keyfile, "r"); char fb[16384]; size_t fn = fread(fb, 1, sizeof fb - 1, f); fb[fn] = 0; fclose(f);
        int c = 0, v = 0; for (char *q = fb; (q = strstr(q, "\"cli\"")); q++) c++; for (char *q = fb; (q = strstr(q, "key_0000000001")); q++) v++;
        CHECK(!st && !bad && c == 20 && v == 20, "daemon and CLI writing at once lose nothing"); }

      // 11. Full: the key that goes makes room for its successor
      while (1) { static uint8_t pk[32] = { 200 }; pk[0]++; if (bridge_grant_trust(pk, "cli", "c")) break; }
      char gone[24]; kid_of((const uint8_t[32]){ 201 }, gone);
      snprintf(rev_j, sizeof rev_j, "[\"%s\"]", gone);
      snprintf(keys_j, sizeof keys_j, "[{\"pub\":\"%s\",\"kind\":\"mobile\",\"label\":\"new\"}]", "ERERERERERERERERERERERERERERERERERERERERERE");
      mint_trust(tl, sizeof tl, sk3, kid3, 100, T + 2003, keys_j, NULL);
      CHECK(bridge_trust_apply(tl, strlen(tl)) != NULL, "full: no room for one more");
      mint_trust(tl, sizeof tl, sk3, kid3, 100, T + 2003, keys_j, rev_j);
      CHECK(bridge_trust_apply(tl, strlen(tl)) == NULL, "full: one out, one in");
    }

    printf("%s\n", fails ? "FAILED" : "all ok");
    return fails ? 1 : 0;
}
