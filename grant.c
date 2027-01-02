// Signed grants — see grant.h.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include "grant.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#  include <windows.h>
#else
#  include <fcntl.h>
#  include <sys/file.h>
#  include <unistd.h>
#endif

#include "json.h"
#include "policy.h"                       // bridge_config_dir
#include "ed25519/monocypher-ed25519.h"
#include "noise.h"                        // noise_random

#define FILE_MAX (64 * 1024)
#define FILE_NAME "trusted-keys.json"

typedef struct {
    char    kid[24];      // "key_" + 12 hex, derived from pub — never taken from the wire
    char    kind[12];     // mobile | web | desktop | cli
    char    label[64];
    uint8_t pub[32];
    int64_t seq;          // version of the last trust list applied from this phone
} gkey_t;

typedef struct { char jti[64]; char kid[24]; char signer_kid[24]; int64_t exp; } live_t;

static struct {
    grant_mode_t mode;
    int      n;
    gkey_t   keys[GRANT_MAX_KEYS];
    int      rn;
    char     revoked[GRANT_MAX_REVOKED][24];
    char     path[1024];
    char     err[160];
    int64_t  loaded_s;                // when the file was last read
    live_t   live[GRANT_MAX_LIVE];
} G;

grant_mode_t bridge_grant_mode(void) { return G.mode; }
const char  *bridge_grant_err(void)  { return G.err; }
const char  *bridge_grant_path(void) { return G.path; }

// ── encoding ───────────────────────────────────────────────────────────────

// base64url or standard, padded or not → bytes. 0 on bad input or overflow.
static size_t b64any_decode(const char *in, size_t n, uint8_t *out, size_t cap) {
    static char tmp[TRUST_MAX_TOKEN];
    if (n == 0 || n > sizeof tmp) return 0;
    for (size_t i = 0; i < n; i++) tmp[i] = in[i] == '-' ? '+' : in[i] == '_' ? '/' : in[i];
    return b64_decode(tmp, n, out, cap);
}

static void b64url_encode(const uint8_t *in, size_t n, char *out, size_t cap) {
    size_t m = b64_encode(in, n, out, cap);
    while (m && out[m - 1] == '=') out[--m] = '\0';
    for (size_t i = 0; i < m; i++) out[i] = out[i] == '+' ? '-' : out[i] == '/' ? '_' : out[i];
}

// A key's name, from SHA-512(pub): the same name is the same key.
static void key_ident(const uint8_t pub[32], char kid[24]) {
    uint8_t h[64];
    crypto_sha512(h, pub, 32);
    snprintf(kid, 24, "key_%02x%02x%02x%02x%02x%02x", h[0], h[1], h[2], h[3], h[4], h[5]);
}

// ── pairing maths (grant.h) ────────────────────────────────────────────────

static void sha_parts(uint8_t h[64], const char *tag, const void *a, size_t an, const void *b, size_t bn) {
    crypto_sha512_ctx c;
    crypto_sha512_init(&c);
    crypto_sha512_update(&c, (const uint8_t *)tag, strlen(tag) + 1);   // NUL keeps the domains apart
    crypto_sha512_update(&c, a, an);
    crypto_sha512_update(&c, b, bn);
    crypto_sha512_final(&c, h);
}

void bridge_pair_commit(const uint8_t nb[PAIR_NONCE], uint8_t out[32]) {
    uint8_t h[64];
    sha_parts(h, "todoforai-pair-commit-v1", nb, PAIR_NONCE, NULL, 0);
    memcpy(out, h, 32);
}

void bridge_pair_code(const char *device_id, const char *kind, const uint8_t pub[32],
                      const uint8_t nb[PAIR_NONCE], const uint8_t np[PAIR_NONCE], char code[PAIR_CODE + 1]) {
    uint8_t h[64], who[160], keys[32 + 2 * PAIR_NONCE];
    int n = snprintf((char *)who, sizeof who, "%s%c%s", device_id, 0, kind);
    if (n < 0 || n >= (int)sizeof who) n = sizeof who - 1;
    memcpy(keys, pub, 32); memcpy(keys + 32, nb, PAIR_NONCE); memcpy(keys + 32 + PAIR_NONCE, np, PAIR_NONCE);
    sha_parts(h, "todoforai-pair-code-v1", who, (size_t)n + 1, keys, sizeof keys);
    for (int i = 0; i < PAIR_CODE; i++) code[i] = PAIR_ALPHABET[h[i] & 31];
    code[PAIR_CODE] = 0;
}

static const gkey_t *find_key(const char *kid) {
    for (int i = 0; i < G.n; i++) if (strcmp(G.keys[i].kid, kid) == 0) return &G.keys[i];
    return NULL;
}

static int is_revoked_in(const char list[][24], int n, const char *kid) {
    for (int i = 0; i < n; i++) if (strcmp(list[i], kid) == 0) return 1;
    return 0;
}

static int is_revoked(const char *kid) {
    return is_revoked_in(G.revoked, G.rn, kid);
}

static int etc_managed(void) { return !strncmp(G.path, "/etc/", 5); }

static int valid_kid(const char *s, size_t n) {
    if (n != 16 || memcmp(s, "key_", 4) != 0) return 0;
    for (size_t i = 4; i < 16; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return 1;
}

static int valid_label(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static void evict_live(void) {
    for (int i = 0; i < GRANT_MAX_LIVE; i++) {
        if (!G.live[i].exp) continue;
        if (!find_key(G.live[i].kid) || is_revoked(G.live[i].kid) ||
            (G.live[i].signer_kid[0] && is_revoked(G.live[i].signer_kid)))
            G.live[i].exp = 0;
    }
}

// ── trusted-keys.json ──────────────────────────────────────────────────────

static void set_broken(const char *why) {
    G.mode = GRANT_ENFORCE; G.n = 0; G.rn = 0;
    snprintf(G.err, sizeof G.err, "%s", why);
}

static int json_has_field(const char *buf, size_t len, const char *name,
                          const char **val, size_t *val_len, json_type_t *vtype) {
    size_t pos = 0, nl = strlen(name);
    const char *k; size_t kl;
    while (json_obj_iter(buf, len, &pos, &k, &kl, val, val_len, vtype) == 1)
        if (kl == nl && memcmp(k, name, nl) == 0) return 1;
    return 0;
}

static int valid_kind(const char *k) {
    return !strcmp(k, "mobile") || !strcmp(k, "web") || !strcmp(k, "desktop") || !strcmp(k, "cli");
}

// One {"pub","kind","label"} entry, of the key file or of a trust list. NULL = ok.
static const char *read_key(const char *v, size_t vl, json_type_t t, gkey_t *k) {
    char pub[64]; size_t pl = 0, x = 0;
    memset(k, 0, sizeof *k);
    if (t != JT_OBJ || !json_get_str_decoded(v, vl, "pub", pub, sizeof pub, &pl) ||
        b64any_decode(pub, pl, k->pub, 32) != 32) return "key entry without a 32-byte \"pub\"";
    if (!json_get_str_decoded(v, vl, "kind", k->kind, sizeof k->kind, &x) || !valid_kind(k->kind))
        return "key entry with a bad \"kind\"";
    if (!json_get_str_decoded(v, vl, "label", k->label, sizeof k->label, &x)) k->label[0] = '\0';
    key_ident(k->pub, k->kid);
    return NULL;
}

// Adds "revoked" of a document to G.revoked, each once. NULL = ok.
static const char *read_revoked(const char *buf, size_t len) {
    const char *rv, *v; size_t rvl, vl, pos = 0; json_type_t t; int r;
    if (!json_has_field(buf, len, "revoked", &rv, &rvl, &t)) return NULL;
    if (t != JT_ARR) return "\"revoked\" must be an array";
    while ((r = json_arr_iter(rv, rvl, &pos, &v, &vl, &t)) == 1) {
        char kid[24];
        if (t != JT_STR || !valid_kid(v, vl)) return "bad \"revoked\" entry";
        memcpy(kid, v, vl); kid[vl] = '\0';
        if (is_revoked(kid)) continue;
        if (G.rn >= GRANT_MAX_REVOKED) return "too many \"revoked\" entries";
        memcpy(G.revoked[G.rn++], kid, sizeof kid);
    }
    return r < 0 ? "malformed \"revoked\" array" : NULL;
}

static void parse(const char *buf, size_t len) {
    char mode[16]; size_t ml = 0;
    if (!json_validate_doc(buf, len)) { set_broken("not valid JSON"); return; }
    if (!json_get_str_decoded(buf, len, "mode", mode, sizeof mode, &ml)) { set_broken("missing \"mode\""); return; }
    if      (!strcmp(mode, "log"))     G.mode = GRANT_LOG;
    else if (!strcmp(mode, "enforce")) G.mode = GRANT_ENFORCE;
    else { set_broken("\"mode\" must be \"log\" or \"enforce\""); return; }

    const char *arr, *why; size_t al;
    if (!json_get_arr(buf, len, "keys", &arr, &al)) { set_broken("missing \"keys\" array"); return; }
    size_t pos = 0; const char *v; size_t vl; json_type_t t; int r;
    while ((r = json_arr_iter(arr, al, &pos, &v, &vl, &t)) == 1) {
        long long seq = 0;
        if (G.n >= GRANT_MAX_KEYS) { set_broken("too many key entries"); return; }
        if ((why = read_key(v, vl, t, &G.keys[G.n]))) { set_broken(why); return; }
        int has = json_get_i64(v, vl, "seq", &seq);
        if (has < 0 || seq < 0) { set_broken("key entry with a bad \"seq\""); return; }
        G.keys[G.n++].seq = seq;
    }
    if (r < 0) { set_broken("malformed \"keys\" array"); return; }
    if ((why = read_revoked(buf, len))) set_broken(why);
}

// bytes read, -2 if absent, -1 on any other failure.
static int read_file(const char *path, char *buf, size_t cap) {
    FILE *f = fopen(path, "rb");
    if (!f) return errno == ENOENT || errno == ENOTDIR ? -2 : -1;
    size_t n = fread(buf, 1, cap, f);
    int bad = ferror(f) || n >= cap;
    fclose(f);
    return bad ? -1 : (int)n;
}

static int user_path(char *out, size_t cap) {
    char dir[1000];
    if (bridge_config_dir(dir, sizeof dir) != 0) return -1;
    return snprintf(out, cap, "%s/" FILE_NAME, dir) < (int)cap ? 0 : -1;
}

void bridge_grant_load(void) {
    static char buf[FILE_MAX + 1];
    char user[1024];
    const char *cand[2] = { NULL, NULL };
#ifndef _WIN32
    cand[0] = "/etc/todoforai/" FILE_NAME;
#endif
    if (user_path(user, sizeof user) == 0) cand[1] = user;
    G.mode = GRANT_OFF; G.n = 0; G.rn = 0; G.path[0] = '\0'; G.err[0] = '\0';
    for (int i = 0; i < 2; i++) {
        if (!cand[i]) continue;
        int n = read_file(cand[i], buf, sizeof buf);
        if (n == -2) continue;
        snprintf(G.path, sizeof G.path, "%s", cand[i]);
        if (n < 0) set_broken("cannot read (or > 64 KiB)");
        else       parse(buf, (size_t)n);
        break;
    }
    // A grant outlives neither its key, revocation, nor the gate being switched off.
    evict_live();
}

// Pick up `trust add|remove|mode`, a deleted file or a new /etc one without a
// restart: the whole (≤ 64 KiB) file is read again, at most once a second,
// so there is no change detection to get wrong.
static void reload(int64_t now_s) {
    if (now_s == G.loaded_s) return;
    G.loaded_s = now_s;
    bridge_grant_load();
}

// ── the machine's own key (grant.h, "The machine's own word") ──────────────

// Its secret and public half. `create`: make it when there is none. 0 = none:
// the gate is off, the key file is IT's or unusable, or the key cannot be read.
static int self_key(uint8_t sk[64], uint8_t pub[32], int create) {
    char user[1024], path[1024], hex[80];
    uint8_t seed[32];
    if (G.mode == GRANT_OFF || G.err[0] || user_path(user, sizeof user) != 0 || strcmp(user, G.path)) return 0;
    snprintf(path, sizeof path, "%.*s/check-key", (int)(strlen(user) - strlen("/" FILE_NAME)), user);
    int n = read_file(path, hex, sizeof hex);
    if (n == -2 && create) {
        if (noise_random(seed, sizeof seed) != 0) return 0;
#ifdef _WIN32
        FILE *f = fopen(path, "wbx");
#else
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);   // O_EXCL: two shims at once keep one key
        FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
#endif
        if (f) {
            for (int i = 0; i < 32; i++) fprintf(f, "%02x", seed[i]);
            if (fclose(f) != 0) remove(path);
        }
        n = read_file(path, hex, sizeof hex);
    }
    if (n < 64) return 0;
    for (int i = 0; i < 32; i++) {
        unsigned b;
        if (sscanf(hex + 2 * i, "%2x", &b) != 1) return 0;
        seed[i] = (uint8_t)b;
    }
    crypto_ed25519_key_pair(sk, pub, seed);
    return 1;
}

int bridge_check_wrap(const char *cmd, char *out, size_t cap) {
    uint8_t h[64];
    crypto_sha512(h, (const uint8_t *)cmd, strlen(cmd));
    int n = snprintf(out, cap, "o=$(mktemp); e=$(mktemp); (\n%s\n) <\"/dev/null\" >\"$o\" 2>\"$e\"; rc=$?; cat \"$o\"; echo; "
                     "echo __TFA_WATCH_%02x%02x%02x%02x%02x%02x%02x%02x__; tail -c 1500 \"$e\"; rm -f \"$o\" \"$e\"; exit $rc",
                     cmd, h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

const char *bridge_check_sign(const char *cmd, const char *device_id, int64_t now_s, char *out, size_t cap) {
    static char text[GRANT_MAX_TOKEN * 16];
    uint8_t sk[64], pub[32], h[64], sig[64], rnd[8];
    char kid[24], hex[65], payload[512], a[720], b[96], dev[200];
    size_t u = 0;
    bridge_grant_load();
    if (!device_id || json_emit_str(dev, sizeof dev, &u, device_id, -1) < 0) return "no machine id";
    int tn = bridge_check_wrap(cmd, text, sizeof text);
    if (tn < 0) return "check too long to sign";
    if (!self_key(sk, pub, 1)) return "this machine signs no checks of its own";
    if (noise_random(rnd, sizeof rnd) != 0) { crypto_wipe(sk, sizeof sk); return "no randomness"; }
    key_ident(pub, kid);
    sha_parts(h, "todoforai-cmd-v1", text, (size_t)tn, NULL, 0);
    for (int i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", h[i]);
    int n = snprintf(payload, sizeof payload,
                     "{\"v\":2,\"typ\":\"cmd\",\"jti\":\"ord_%02x%02x%02x%02x%02x%02x%02x%02x\",\"kid\":\"%s\",\"devices\":[%.*s],\"cmd\":\"%s\",\"iat\":%lld,\"exp\":%lld}",
                     rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5], rnd[6], rnd[7], kid, (int)u, dev, hex,
                     (long long)now_s, (long long)now_s + ORDER_SELF_TTL_S);
    if (n < 0 || (size_t)n >= sizeof payload) { crypto_wipe(sk, sizeof sk); return "machine id too long"; }
    crypto_ed25519_sign(sig, sk, (const uint8_t *)payload, (size_t)n);
    crypto_wipe(sk, sizeof sk);
    b64url_encode((const uint8_t *)payload, (size_t)n, a, sizeof a);
    b64url_encode(sig, 64, b, sizeof b);
    return snprintf(out, cap, "%s.%s", a, b) < (int)cap ? NULL : "token does not fit";
}

// ── grants ─────────────────────────────────────────────────────────────────

// Default is gated, so a frame type added later needs a grant until someone
// decides otherwise. Exempt, and why:
//   ping, grant,           the protocol itself
//     trust_list
//   detach, task_kill,     only stop or list what a grant already started
//     task_list
//   cdp_local_result,      answers to requests this machine's own user made
//     shell:*
//   subagent_token         the bridge's own API token and update notice; the
//                          update channel is trusted by decision, not by grant
int bridge_grant_gated(const char *t, size_t n) {
    #define T(s)  (n == sizeof(s) - 1 && memcmp(t, s, n) == 0)
    #define P(s)  (n >= sizeof(s) - 1 && memcmp(t, s, sizeof(s) - 1) == 0)
    return !(T("ping") || T("grant") || T("trust_list") || T("detach") || T("task_kill") || T("task_list") ||
             T("cdp_local_result") || P("shell:") || T("subagent_token"));
    #undef T
    #undef P
}

// Is this machine among "devices"? `alone`: it has to be the only one.
static int devices_include(const char *payload, size_t len, const char *device_id, int alone) {
    const char *arr; size_t al, pos = 0; const char *v; size_t vl; json_type_t t;
    size_t dl = strlen(device_id);
    int n = 0, here = 0;
    if (!json_get_arr(payload, len, "devices", &arr, &al)) return 0;
    for (; json_arr_iter(arr, al, &pos, &v, &vl, &t) == 1; n++)
        if (t == JT_STR && vl == dl && memcmp(v, device_id, dl) == 0) here = 1;
    return here && (!alone || n == 1);
}

// "b64url(payload).b64url(sig)" → the payload, which must be JSON. NULL = ok.
static const char *unpack(const char *tok, size_t tok_len, uint8_t *payload, size_t cap, size_t *pl, uint8_t sig[65]) {
    const char *dot = memchr(tok, '.', tok_len);
    if (!dot) return "grant is not payload.signature";
    *pl = b64any_decode(tok, (size_t)(dot - tok), payload, cap);
    if (*pl == 0 || !json_validate_doc((const char *)payload, *pl)) return "grant payload is not base64url JSON";
    if (b64any_decode(dot + 1, tok_len - (size_t)(dot + 1 - tok), sig, 65) != 64) return "grant signature is not 64 bytes";
    return NULL;
}

// The grant names a key that is not in the file, but brings a phone's word for
// it ("cert", grant.h). Out: that key, and the phone's entry it rests on.
static const char *vouched(const char *grant, size_t gl, const char *kid, int64_t now_s,
                           uint8_t pub[32], const gkey_t **phone, long long *until) {
    char cert[CERT_MAX_TOKEN], typ[8], by[24], pub_s[64], own[24];
    uint8_t payload[CERT_MAX_TOKEN], sig[65], raw[64];
    size_t cl = 0, pl = 0, x = 0;
    long long v = 0, iat = 0;
    if (!json_get_str_decoded(grant, gl, "cert", cert, sizeof cert, &cl)) return "grant signed by a key this machine does not trust";
    if (unpack(cert, cl, payload, sizeof payload, &pl, sig)) return "grant carries a malformed cert";
    const char *p = (const char *)payload;
    if (!json_get_str_decoded(p, pl, "kid", by, sizeof by, &x)) return "grant carries a malformed cert";
    *phone = find_key(by);
    if (!*phone || strcmp((*phone)->kind, "mobile")) return "cert is not from a phone this machine trusts";
    if (is_revoked(by)) return "cert phone key is revoked";
    if (crypto_ed25519_check(sig, (*phone)->pub, payload, pl) != 0) return "cert signature does not verify";

    if (json_get_i64(p, pl, "v", &v) != 1 || v != 1 ||
        !json_get_str_decoded(p, pl, "typ", typ, sizeof typ, &x) || strcmp(typ, "key") ||
        !json_get_str_decoded(p, pl, "pub", pub_s, sizeof pub_s, &x) || b64any_decode(pub_s, x, raw, sizeof raw) != 32 ||
        json_get_i64(p, pl, "iat", &iat) != 1 || json_get_i64(p, pl, "exp", until) != 1) return "grant carries a malformed cert";
    if (iat < 0 || *until <= iat || *until - iat > CERT_MAX_TTL_S || iat > now_s + GRANT_SKEW_S) return "cert lifetime must be 1 s to 90 days";
    if (*until <= now_s) return "cert has expired: approve that device on the phone again";
    memcpy(pub, raw, 32);
    key_ident(pub, own);
    return strcmp(own, kid) ? "cert is for another key" : NULL;
}

// What a verified token says. `payload` is the static buffer of verify().
typedef struct { const char *payload; size_t len; char jti[64]; char kid[24]; const gkey_t *key; int64_t exp; } claims_t;

// The checks every token shares: version, signature, lifetime, this machine.
static const char *verify(const char *tok, size_t tok_len, int version, int64_t max_ttl,
                          const char *device_id, int64_t now_s, claims_t *out) {
    reload(now_s);
    if (tok_len == 0 || tok_len > GRANT_MAX_TOKEN) return "grant missing or too long";

    static uint8_t payload[GRANT_MAX_TOKEN];
    uint8_t sig[65];
    size_t pl = 0;
    const char *why = unpack(tok, tok_len, payload, sizeof payload, &pl, sig);
    if (why) return why;

    const char *p = (const char *)payload;
    char kid[24]; size_t x = 0;
    long long v = 0, iat = 0, exp = 0, until = INT64_MAX;
    if (json_get_i64(p, pl, "v", &v) != 1 || v != version) return "unsupported grant version";
    if (!json_get_str_decoded(p, pl, "kid", kid, sizeof kid, &x)) return "grant without kid";
    if (!json_get_str_decoded(p, pl, "jti", out->jti, sizeof out->jti, &x) || x == 0) return "grant without jti";
    if (json_get_i64(p, pl, "iat", &iat) != 1 || json_get_i64(p, pl, "exp", &exp) != 1) return "grant without iat/exp";

    if (is_revoked(kid)) return "grant key is revoked";

    // Signature first: nothing below is believed until the key vouches for it.
    // `k`: the entry of the key file this rests on, the signer's own or its phone's.
    const gkey_t *k = find_key(kid);
    uint8_t pub[32], sk[64];
    char own[24] = "";
    int self = !k && version == 2 && self_key(sk, pub, 0);   // a signed command only: its own key opens no grant
    if (self) { crypto_wipe(sk, sizeof sk); key_ident(pub, own); self = !strcmp(own, kid); }
    if (k) memcpy(pub, k->pub, 32);
    else if (!self && (why = vouched(p, pl, kid, now_s, pub, &k, &until))) return why;
    if (crypto_ed25519_check(sig, pub, payload, pl) != 0) return "grant signature does not verify";

    if (iat < 0 || exp <= iat || exp - iat > max_ttl) return "grant lifetime is out of range";
    if (iat > now_s + GRANT_SKEW_S) return "grant is dated in the future";
    if (exp <= now_s) return "grant has expired";
    if (!device_id || !devices_include(p, pl, device_id, version == 2)) return "grant is for other machines";
    // The phone is ahead of what this machine was given of its trust list: the backend holds a revocation back.
    long long trust = 0;
    if (json_get_i64(p, pl, "trust", &trust) < 0) return "grant with a bad \"trust\"";
    if (trust > (k && !strcmp(k->kid, kid) ? k->seq : 0) && !etc_managed())
        return "the signer's latest trust list has not arrived here";
    out->payload = p; out->len = pl; out->key = k;
    memcpy(out->kid, kid, sizeof out->kid);
    out->exp = (int64_t)(exp < until ? exp : until);
    return NULL;
}

const char *bridge_grant_accept(const char *tok, size_t tok_len, const char *device_id, int64_t now_s) {
    claims_t c;
    const char *why = verify(tok, tok_len, 1, GRANT_MAX_TTL_S, device_id, now_s, &c);
    if (why) return why;

    live_t *slot = &G.live[0];
    for (int i = 0; i < GRANT_MAX_LIVE; i++) {
        live_t *l = &G.live[i];
        if (l->exp && strcmp(l->jti, c.jti) == 0) { slot = l; break; }     // resent: same slot
        if (l->exp <= now_s) l->exp = 0;
        if (l->exp < slot->exp) slot = l;                                // free, else soonest to expire
    }
    snprintf(slot->jti, sizeof slot->jti, "%s", c.jti);
    snprintf(slot->kid, sizeof slot->kid, "%s", c.key->kid);    // gone with that entry
    snprintf(slot->signer_kid, sizeof slot->signer_kid, "%s", c.kid); // gone if signer revoked
    slot->exp = c.exp;
    return NULL;
}

// A signed command answers for the command only, so whatever else could change
// what it does (cwd, an existing shell, outliving the step) is not allowed in
// its frame. Listed is what may be there; a field added later is refused.
static int order_field_ok(const char *k, size_t n) {
    static const char *const OK[] = {
        "type", "blockId", "cmdB64", "order", "token", "timeoutMs", "output", "noInput", "timeZone",
        "todoId", "agentSettingsId", "modelId", "groupTag", "projectId",
        "frontendId", "frontendKind", "chatMessageId", "chatBlockId",
    };
    for (size_t i = 0; i < sizeof OK / sizeof *OK; i++)
        if (strlen(OK[i]) == n && memcmp(OK[i], k, n) == 0) return 1;
    return 0;
}

const char *bridge_order_check(const char *msg, size_t msg_len, const char *device_id, int64_t now_s) {
    const char *tok, *b64, *k, *val; size_t tl, bl, kl, vl, pos = 0, x = 0; json_type_t t;
    if (!json_get_str(msg, msg_len, "order", &tok, &tl)) return "";
    if (!json_validate_doc(msg, msg_len)) return "malformed frame";
    while (json_obj_iter(msg, msg_len, &pos, &k, &kl, &val, &vl, &t) == 1)
        if (!order_field_ok(k, kl)) return "a signed command runs on its own: no session, cwd or background";

    claims_t c; char typ[8], want[65], have[65];
    const char *why = verify(tok, tl, 2, ORDER_MAX_TTL_S, device_id, now_s, &c);
    if (why) return why;
    if (!json_get_str_decoded(c.payload, c.len, "typ", typ, sizeof typ, &x) || strcmp(typ, "cmd") ||
        !json_get_str_decoded(c.payload, c.len, "cmd", want, sizeof want, &x) || x != 64) return "not a signed command";

    // The bytes `run` will execute: decoded the same way from the same field.
    if (!json_get_str(msg, msg_len, "cmdB64", &b64, &bl)) return "no command";
    uint8_t *cmd = malloc(bl + 4), h[64];
    if (!cmd) return "out of memory";
    size_t n = b64_decode(b64, bl, cmd, bl + 4);
    sha_parts(h, "todoforai-cmd-v1", cmd, n, NULL, 0);
    free(cmd);
    for (int i = 0; i < 32; i++) snprintf(have + 2 * i, 3, "%02x", h[i]);
    return n && !strcmp(want, have) ? NULL : "signed for another command";
}

int bridge_grant_live(int64_t now_s) {
    reload(now_s);
    for (int i = 0; i < GRANT_MAX_LIVE; i++) if (G.live[i].exp > now_s) return 1;
    return 0;
}

// ── CLI ────────────────────────────────────────────────────────────────────

static int ensure_dir(const char *dir) {
#ifdef _WIN32
    CreateDirectoryA(dir, NULL);
    return 0;
#else
    char p[1000];
    size_t n = strlen(dir);
    if (n == 0 || n >= sizeof p) return -1;
    memcpy(p, dir, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (p[i] == '/') {
            p[i] = '\0';
            if (mkdir(p, 0700) != 0 && errno != EEXIST) return -1;
            p[i] = '/';
        }
    }
    return (mkdir(p, 0700) == 0 || errno == EEXIST) ? 0 : -1;
#endif
}

#ifdef _WIN32
static HANDLE trust_lock_h = INVALID_HANDLE_VALUE;
#endif

static int trust_lock(void) {
    char dir[1000], lpath[1040];
    if (bridge_config_dir(dir, sizeof dir) != 0 || ensure_dir(dir) != 0) return -1;
    if (snprintf(lpath, sizeof lpath, "%s/trusted-keys.lock", dir) >= (int)sizeof lpath) return -1;
#ifdef _WIN32
    // Shared with nobody while open; held for milliseconds, so a busy one is waited for.
    for (int i = 0; i < 200; i++) {
        HANDLE h = CreateFileA(lpath, GENERIC_WRITE, 0, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) { trust_lock_h = h; return 0; }
        if (GetLastError() != ERROR_SHARING_VIOLATION) return -1;
        Sleep(10);
    }
    return -1;
#else
    int fd = open(lpath, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (flock(fd, LOCK_EX) != 0) { close(fd); return -1; }
    return fd;
#endif
}

static void trust_unlock(int fd) {
#ifndef _WIN32
    if (fd >= 0) { flock(fd, LOCK_UN); close(fd); }
#else
    if (fd >= 0) { CloseHandle(trust_lock_h); trust_lock_h = INVALID_HANDLE_VALUE; }
#endif
}

static int save(void) {
    char path[1024], tmp[1056], dir[1000];
    if (bridge_config_dir(dir, sizeof dir) != 0 || user_path(path, sizeof path) != 0) return -1;
    if (ensure_dir(dir) != 0) return -1;
#ifdef _WIN32
    snprintf(tmp, sizeof tmp, "%s.tmp.%lu", path, (unsigned long)GetCurrentProcessId());
    FILE *f = fopen(tmp, "wb");
#else
    snprintf(tmp, sizeof tmp, "%s.tmp.%ld", path, (long)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    FILE *f = fd >= 0 ? fdopen(fd, "w") : NULL;
#endif
    if (!f) return -1;
    fprintf(f, "{\n  \"mode\": \"%s\",\n", G.mode == GRANT_ENFORCE ? "enforce" : "log");
    fputs("  \"keys\": [", f);
    for (int i = 0; i < G.n; i++) {
        char pub[48], lab[400]; size_t u = 0;
        b64url_encode(G.keys[i].pub, 32, pub, sizeof pub);
        if (json_emit_str(lab, sizeof lab, &u, G.keys[i].label, -1) < 0) { fclose(f); remove(tmp); return -1; }
        fprintf(f, "%s\n    {\"kind\": \"%s\", \"label\": %.*s, \"pub\": \"%s\"",
                i ? "," : "", G.keys[i].kind, (int)u, lab, pub);
        if (G.keys[i].seq > 0) fprintf(f, ", \"seq\": %lld", (long long)G.keys[i].seq);
        fputc('}', f);
    }
    fputs(G.n ? "\n  ]" : "]", f);
    if (G.rn > 0) {
        fputs(",\n  \"revoked\": [", f);
        for (int i = 0; i < G.rn; i++)
            fprintf(f, "%s\"%s\"", i ? ", " : "", G.revoked[i]);
        fputs("]", f);
    }
    fputs("\n}\n", f);
    if (fflush(f) != 0) { fclose(f); remove(tmp); return -1; }
#ifndef _WIN32
    if (fsync(fileno(f)) != 0) { fclose(f); remove(tmp); return -1; }
#endif
    if (fclose(f) != 0) { remove(tmp); return -1; }
#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING)) { remove(tmp); return -1; }
#else
    if (rename(tmp, path) != 0) { remove(tmp); return -1; }
#endif
    snprintf(G.path, sizeof G.path, "%s", path);
    return 0;
}

// A list only adds and revokes, so what the local user trusted stays, and an
// older list or one of another phone never undoes a revocation.
static const char *merge_list(const char *p, size_t pl, const char *kid, int64_t seq) {
    const char *arr, *v, *why; size_t al, vl, pos = 0; json_type_t t; int r;
    if ((why = read_revoked(p, pl))) return why;
    if (is_revoked(kid)) return "a phone cannot revoke itself";
    if (!json_get_arr(p, pl, "keys", &arr, &al)) return "trust list missing keys";
    int n = 0;                                                // first, as a key that goes makes room for its successor
    for (int i = 0; i < G.n; i++) {
        if (is_revoked(G.keys[i].kid)) continue;
        if (!strcmp(G.keys[i].kid, kid)) G.keys[i].seq = seq;
        if (n != i) G.keys[n] = G.keys[i];
        n++;
    }
    G.n = n;
    while ((r = json_arr_iter(arr, al, &pos, &v, &vl, &t)) == 1) {
        gkey_t k;
        if ((why = read_key(v, vl, t, &k))) return why;
        if (strcmp(k.kind, "mobile")) return "a trust list adds phones only";   // the rest: a cert, which ends
        if (!valid_label(k.label, strlen(k.label))) return "trust list key has a bad label";
        if (find_key(k.kid) || is_revoked(k.kid)) continue;
        if (G.n >= GRANT_MAX_KEYS) return "too many keys";
        G.keys[G.n++] = k;
    }
    if (r < 0) return "malformed \"keys\" array";
    return save() == 0 ? NULL : "cannot write " FILE_NAME;
}

static const char *trust_apply_locked(const char *tok, size_t tok_len) {
    bridge_grant_load();
    if (G.mode == GRANT_OFF) return "no trusted keys: pair a phone locally first";
    if (G.err[0]) return "key file is unusable";
    if (etc_managed()) return "keys are managed in /etc";
    if (tok_len == 0 || tok_len > TRUST_MAX_TOKEN) return "trust list missing or too long";

    static uint8_t payload[TRUST_MAX_TOKEN];
    uint8_t sig[65];
    size_t pl = 0;
    const char *why = unpack(tok, tok_len, payload, sizeof payload, &pl, sig);
    if (why) return why;

    const char *p = (const char *)payload;
    char typ[16], kid[24]; size_t x = 0;
    long long v = 0, seq = 0;
    if (json_get_i64(p, pl, "v", &v) != 1 || v != 1) return "unsupported trust list version";
    if (!json_get_str_decoded(p, pl, "typ", typ, sizeof typ, &x) || strcmp(typ, "trust")) return "not a trust list";
    if (!json_get_str_decoded(p, pl, "kid", kid, sizeof kid, &x)) return "trust list without kid";
    if (json_get_i64(p, pl, "seq", &seq) != 1 || seq < 1) return "trust list without valid seq";

    if (is_revoked(kid)) return "trust list signer is revoked";
    const gkey_t *signer = find_key(kid);
    if (!signer || strcmp(signer->kind, "mobile")) return "trust list not signed by a trusted phone";
    if (crypto_ed25519_check(sig, signer->pub, payload, pl) != 0) return "trust list signature does not verify";
    if (seq <= signer->seq) return NULL;                      // resent on every connect

    why = merge_list(p, pl, kid, seq);
    if (why) bridge_grant_load();                             // all or nothing: back to what the file says
    else     evict_live();
    return why;
}

const char *bridge_trust_apply(const char *tok, size_t tok_len) {
    int lfd = trust_lock();
    if (lfd < 0) return "cannot lock trust file";
    const char *why = trust_apply_locked(tok, tok_len);
    trust_unlock(lfd);
    return why;
}

static void list(void) {
    if (G.mode == GRANT_OFF) { printf("no trusted keys: the backend needs no grant on this machine\n"); return; }
    printf("%s (mode: %s)\n", G.path, G.mode == GRANT_ENFORCE ? "enforce" : "log");
    for (int i = 0; i < G.n; i++) {
        char kid[24];
        key_ident(G.keys[i].pub, kid);
        printf("  %s  %-7s  %s\n", kid, G.keys[i].kind, G.keys[i].label);
    }
    if (G.rn > 0) {
        printf("revoked (%d):", G.rn);
        for (int i = 0; i < G.rn; i++) printf(" %s", G.revoked[i]);
        putchar('\n');
    }
}

static int usable(void) {
    if (G.err[0]) { fprintf(stderr, "error: %s is unusable: %s\n", G.path, G.err); return 0; }
    if (etc_managed()) {
        fprintf(stderr, "error: keys are managed in %s; edit that file\n", G.path); return 0;
    }
    return 1;
}

const char *bridge_grant_trust(const uint8_t pub[32], const char *kind, const char *label) {
    gkey_t k; memset(&k, 0, sizeof k);
    int lfd = trust_lock();
    if (lfd < 0) return "cannot lock trust file";
    bridge_grant_load();
    if (!usable()) { trust_unlock(lfd); return "the key file is not writable here"; }
    if (!valid_kind(kind) || strlen(label) >= sizeof k.label) { trust_unlock(lfd); return "bad kind or label"; }
    memcpy(k.pub, pub, 32);
    key_ident(k.pub, k.kid);
    if (is_revoked(k.kid)) { trust_unlock(lfd); return "key is revoked"; }
    snprintf(k.kind, sizeof k.kind, "%s", kind);
    snprintf(k.label, sizeof k.label, "%s", label);
    if (!find_key(k.kid)) {
        if (G.n >= GRANT_MAX_KEYS) { trust_unlock(lfd); return "too many keys"; }
        if (G.mode == GRANT_OFF) G.mode = GRANT_LOG;      // first key: observe before refusing
        G.keys[G.n++] = k;
        if (save() != 0) { trust_unlock(lfd); return "cannot write " FILE_NAME; }
    }
    trust_unlock(lfd);
    list();
    printf("a running bridge picks this up within a second\n");
    return NULL;
}

int cmd_trust(int argc, char **argv) {
    static const char *USAGE =
        "Usage: todoforai-bridge trust pair\n"
        "                              add PUBKEY [--kind mobile|web|desktop|cli] [--label TEXT] [-y]\n"
        "                              remove KID | list | mode log|enforce\n";
    if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
        fputs(USAGE, stdout);
        printf("\nWith trusted keys the backend may act on this machine only while a grant\n"
               "signed by one of them is live, so a breached backend alone cannot run\n"
               "anything here. Keys belong to your own devices: `pair` fetches one from\n"
               "your phone and shows an 8-character code to compare with the phone's.\n\n"
               "  mode log       allow everything, report what enforce would refuse\n"
               "  mode enforce   refuse without a live grant\n"
               "Delete the file to switch grants off.\n");
        return 0;
    }
    bridge_grant_load();
    const char *sub = argv[1];
    if (!strcmp(sub, "list")) {
        if (G.err[0]) { fprintf(stderr, "error: %s is unusable: %s\n", G.path, G.err); return 1; }
        list(); return 0;
    }
    if (!usable()) return 1;

    if (!strcmp(sub, "add")) {
        const char *pub_s = NULL, *kind = "mobile", *label = ""; int yes = 0;
        for (int i = 2; i < argc; i++) {
            if      (!strcmp(argv[i], "-y")) yes = 1;
            else if (!strcmp(argv[i], "--kind")  && i + 1 < argc) kind  = argv[++i];
            else if (!strcmp(argv[i], "--label") && i + 1 < argc) label = argv[++i];
            else if (!pub_s) pub_s = argv[i];          // may start with '-': base64url
            else { fputs(USAGE, stderr); return 2; }
        }
        gkey_t k; memset(&k, 0, sizeof k);
        if (!pub_s || b64any_decode(pub_s, strlen(pub_s), k.pub, 32) != 32 || strlen(pub_s) > 44) {
            fprintf(stderr, "error: PUBKEY must be a base64url Ed25519 public key (32 bytes)\n"); return 2;
        }
        if (!valid_kind(kind) || strlen(label) >= sizeof k.label) { fputs(USAGE, stderr); return 2; }
        key_ident(k.pub, k.kid);
        snprintf(k.kind, sizeof k.kind, "%s", kind);
        snprintf(k.label, sizeof k.label, "%s", label);
        printf("key %s (%s)\n", k.kid, kind);
        if (!yes && !find_key(k.kid)) {
            char ans[8];
            printf("Trust this key [y/N]: "); fflush(stdout);
            if (!fgets(ans, sizeof ans, stdin) || (ans[0] != 'y' && ans[0] != 'Y')) { printf("not added\n"); return 1; }
        }
        const char *why = bridge_grant_trust(k.pub, kind, label);
        if (why) { fprintf(stderr, "error: %s\n", why); return 1; }
        return 0;
    } else if (!strcmp(sub, "remove") && argc == 3) {
        int lfd = trust_lock();
        if (lfd < 0) { fprintf(stderr, "error: cannot lock trust file\n"); return 1; }
        bridge_grant_load();
        if (!usable()) { trust_unlock(lfd); return 1; }
        int at = -1;
        for (int i = 0; i < G.n; i++) if (!strcmp(G.keys[i].kid, argv[2])) at = i;
        if (at < 0) { trust_unlock(lfd); fprintf(stderr, "error: no trusted key %s\n", argv[2]); return 1; }
        if (G.n == 1 && G.mode == GRANT_ENFORCE)
            printf("warning: last key removed in enforce mode: the backend can no longer act here\n");
        memmove(&G.keys[at], &G.keys[at + 1], (size_t)(G.n - at - 1) * sizeof G.keys[0]);
        G.n--;
        int err = save();
        trust_unlock(lfd);
        if (err != 0) { fprintf(stderr, "error: cannot write %s: %s\n", FILE_NAME, strerror(errno)); return 1; }
    } else if (!strcmp(sub, "mode") && argc == 3 && (!strcmp(argv[2], "log") || !strcmp(argv[2], "enforce"))) {
        int lfd = trust_lock();
        if (lfd < 0) { fprintf(stderr, "error: cannot lock trust file\n"); return 1; }
        bridge_grant_load();
        if (!usable()) { trust_unlock(lfd); return 1; }
        grant_mode_t m = !strcmp(argv[2], "log") ? GRANT_LOG : GRANT_ENFORCE;
        if (m == GRANT_ENFORCE && G.n == 0) { trust_unlock(lfd); fprintf(stderr, "error: add a key before enforcing\n"); return 1; }
        G.mode = m;
        int err = save();
        trust_unlock(lfd);
        if (err != 0) { fprintf(stderr, "error: cannot write %s: %s\n", FILE_NAME, strerror(errno)); return 1; }
    } else {
        fputs(USAGE, stderr); return 2;
    }
    list();
    printf("a running bridge picks this up within a second\n");
    return 0;
}
