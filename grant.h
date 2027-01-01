// Signed grants: the backend may act on THIS machine only while a key the
// local user trusts says so.
//
// Threat: a breached backend. It holds the Noise channel and the device
// secret, so nothing it sends proves the user asked. A grant does: a short
// lived statement signed (Ed25519, RFC 8032) by a key whose private half
// lives on the user's own device (phone, browser, desktop, CLI) and whose
// public half is in trusted-keys.json here. That file is written only by a
// local actor (`trust add`, IT via /etc), never by the wire.
//
// Wire: ← {"type":"grant","grant":"<token>"}, sent once per grant (again
// after a reconnect is harmless). token = b64url(payload) "." b64url(sig64),
// sig over the payload bytes as sent. payload:
//   {"v":1,"jti":"grt_…","kid":"key_…","devices":["dev_…"],"iat":S,"exp":S}
// The bridge keeps verified grants in memory; every backend frame that acts
// on the machine (all but the few listed at bridge_grant_gated) passes only
// while one is unexpired. Work already started is not cut off at expiry.
// Grants are not attached to frames: the bridge cannot tie a grant to a
// command's content, so a per-frame copy would add bytes and no safety.
//
// What this buys: with no live grant a breached backend can do nothing here.
// What it does not: while a grant is live the backend is trusted as before
// (device policy still confines where). Keep grants short.
//
// Modes (trusted-keys.json "mode"): no file ⇒ off, today's behaviour;
// "log" ⇒ allow, report what enforce would refuse; "enforce" ⇒ refuse with
// GRANT_REQUIRED. An unreadable/invalid file ⇒ enforce with no keys.
//
// Invariant shared with policy.h: the config dir is never inside a jailed
// workspace, so a granted shell cannot add its own key. Without a jailing
// policy a granted command runs as the user and can; use /etc (root-owned)
// where that matters.
#ifndef BRIDGE_GRANT_H
#define BRIDGE_GRANT_H

#include <stddef.h>
#include <stdint.h>

#define GRANT_MAX_KEYS     32
#define GRANT_MAX_LIVE     16
#define GRANT_MAX_TTL_S    (24 * 3600)
#define GRANT_SKEW_S       60
#define GRANT_MAX_TOKEN    4096

typedef enum { GRANT_OFF = 0, GRANT_LOG, GRANT_ENFORCE } grant_mode_t;

// Load /etc/todoforai/trusted-keys.json (wins) or the per-user one. Never
// fails hard; a bad file leaves enforce mode with no keys and the reason in
// bridge_grant_err().
void         bridge_grant_load(void);
grant_mode_t bridge_grant_mode(void);
const char  *bridge_grant_err(void);      // "" when the file is fine
const char  *bridge_grant_path(void);     // "" when off

// 1 unless the type is on the short exempt list (grant.c): unknown = gated.
int bridge_grant_gated(const char *type, size_t type_len);

// Verify a token for this device and remember it until it expires.
// NULL = accepted; otherwise why not (static string).
const char *bridge_grant_accept(const char *tok, size_t tok_len, const char *device_id, int64_t now_s);

// 1 while some accepted grant is unexpired and its key still trusted.
// Re-reads the key file at most once a second.
int bridge_grant_live(int64_t now_s);

// `todoforai-bridge trust add PUBKEY | remove KID | list | mode log|enforce`
int cmd_trust(int argc, char **argv);

#endif
