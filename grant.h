// Signed grants: the backend may act on THIS machine only while a key the
// local user trusts says so.
//
// Threat: a breached backend. It holds the Noise channel and the device
// secret, so nothing it sends proves the user asked. A grant does: a short
// lived statement signed (Ed25519, RFC 8032) by a key whose private half
// lives on the user's own device (phone, browser, desktop, CLI) and whose
// public half is in trusted-keys.json here. Initial trust is established only by a local
// actor (`trust pair`/`trust add`, IT via /etc), never by the wire. Once a
// mobile key is trusted, that phone may send trust lists ("Trust lists" below).
//
// Wire: ← {"type":"grant","grant":"<token>"}, sent once per grant (again
// after a reconnect is harmless). token = b64url(payload) "." b64url(sig64),
// sig over the payload bytes as sent. payload:
//   {"v":1,"jti":"grt_…","kid":"key_…","devices":["dev_…"],"iat":S,"exp":S}
// A key that is not in the file may sign too if a phone that is vouches for
// it: the payload then also has "cert", a token of the same form whose payload
// is {"v":1,"typ":"key","kid":<phone's>,"pub","kind","iat","exp"}, at most 90
// days. One step only: a vouched key vouches for nobody. Nothing is stored
// here for it, and it ends with the cert or with the phone's entry.
//
// The bridge keeps verified grants in memory; every backend frame that acts
// on the machine (all but the few listed at bridge_grant_gated) passes only
// while one is unexpired. Work already started is not cut off at expiry.
// Grants are not attached to frames: the bridge cannot tie a grant to a
// command's content, so a per-frame copy would add bytes and no safety.
//
// Trust lists: a phone trusted here adds phones it approved itself and revokes
// keys, on all machines at once, also those offline now (the backend keeps the
// list and sends it at every connect). Wire: ← {"type":"trust_list",
// "trustList":"<token>"}, payload:
//   {"v":1,"typ":"trust","kid","seq":N,"iat","keys":[{pub,kind,label}],"revoked":[kid…]}
// It only adds to what is here: keys trusted locally stay, a revocation is never
// undone by a list. `seq` counts each phone's own lists, so phones need not agree
// on a number. The phone's later grants carry "trust":N, and a machine that has
// not seen list N refuses them: a backend that holds a revocation back, or
// replays an old list to a new machine, makes the phone's own work fail visibly.
// What that cannot stop: the holder of a stolen key together with a breached
// backend that hides the list; for a vouched key that ends with its cert.
// Never applied when off, unusable or under /etc. Recovery, should a stolen
// phone have revoked the good ones: delete the file here and `trust pair` again.
//
// Signed commands: work set ahead (a tfa-wait watch check) runs when no grant
// may be live. Its command is known beforehand, so it is signed itself and the
// token rides in the run frame ("order"). payload:
//   {"v":2,"typ":"cmd","jti","kid","cert"?,"devices":[…],"cmd":"<hex>","iat","exp"}
// cmd = first 32 bytes of SHA-512("todoforai-cmd-v1" NUL command bytes), at
// most 31 days. It opens this one run and nothing else: no other command, no
// existing session, no cwd (bridge_order_check). Within its days it may be run
// again, any number of times: a watch repeats, and nothing is stored here.
// v 2, because a bridge from before this takes any v 1 payload for a grant.
//
// The machine's own word: `tfa-wait --watch` typed in a shell here sets a check
// for this very machine, so the tfa-wait shim signs it on the spot with the
// machine's own key (check-key beside the per-user key file, made on first
// use). That key answers for signed commands of this machine only, never for a
// grant or a cert, and only while the per-user key file is the one in force:
// under /etc the owner is IT, and a shell must not sign for itself. Who can run
// a command here as the user could already leave one behind, so this hands out
// nothing new; a jailed shell cannot read the key and its check goes to the
// phone as before.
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
#define ORDER_MAX_TTL_S    (31 * 24 * 3600)
#define CERT_MAX_TOKEN     1024
#define CERT_MAX_TTL_S     (90 * 24 * 3600)
#define GRANT_MAX_REVOKED  256
#define TRUST_MAX_TOKEN    16384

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

// Verify and apply a trust list ("Trust lists" above). NULL = applied, or
// nothing new in it; otherwise why not (static string), with nothing changed.
const char *bridge_trust_apply(const char *tok, size_t tok_len);

// 1 while some accepted grant is unexpired and its key still trusted.
// Re-reads the key file at most once a second.
int bridge_grant_live(int64_t now_s);

// May this whole `run` frame go ahead on its signed command alone? NULL = yes,
// otherwise why not (static string; "" when it carries no "order").
const char *bridge_order_check(const char *msg, size_t msg_len, const char *device_id, int64_t now_s);

// Sign the check `cmd` (as tfa-wait --watch takes it) for this machine with the
// machine's own key, 30 days. NULL = `out` holds the token; otherwise why not.
#define ORDER_SELF_TTL_S   (30 * 24 * 3600)
const char *bridge_check_sign(const char *cmd, const char *device_id, int64_t now_s, char *out, size_t cap);
// The text a check runs as; the backend (signedCommands.ts wrapCheck) and the
// phone build the same bytes. Length, or -1 when it does not fit.
int bridge_check_wrap(const char *cmd, char *out, size_t cap);

// Trust a key as `trust add -y` does and print the list. NULL = trusted.
const char *bridge_grant_trust(const uint8_t pub[32], const char *kind, const char *label);

// Pairing: how a device's key gets here through a backend that may be
// breached (`trust pair`, subcmd.c). Short codes cannot be compared naively:
// the relay would grind a key of its own until the code matches. So:
//   1. machine → commit = H(Nb)            (Nb: 16 random bytes, kept secret)
//   2. device  → its public key, kind, Np  (16 random bytes)
//   3. machine → Nb
// and both show code = 8 characters of H(device id, kind, key, Nb, Np), 5 bits each, in the
// alphabet of the login code (no 0/O/1/I), shown as ABCD-EFGH. A relay
// that swaps the key had to choose it before step 3 and had to fix the
// phone's view of Nb in step 1, so the two codes match by luck only: one in
// 2^40. The person at the machine compares and
// confirms, only there: a yes from the phone would come through the relay.
// The machine then reports the outcome, so the phone knows to sign for it.
#define PAIR_NONCE 16
#define PAIR_CODE 8
#define PAIR_ALPHABET "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
void bridge_pair_commit(const uint8_t nb[PAIR_NONCE], uint8_t out[32]);
void bridge_pair_code(const char *device_id, const char *kind, const uint8_t pub[32],
                      const uint8_t nb[PAIR_NONCE], const uint8_t np[PAIR_NONCE], char code[PAIR_CODE + 1]);
// On the wire every pairing value is lowercase hex.

// `todoforai-bridge trust add PUBKEY | remove KID | list | mode log|enforce`
// (`trust pair` is cmd_trust_pair, subcmd.c: it needs the network.)
int cmd_trust(int argc, char **argv);

#endif
