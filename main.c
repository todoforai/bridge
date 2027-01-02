// TODOforAI Bridge — C runtime. TCP → WebSocket → Noise_NX → PTY relay.
//
// Protocol (inside Noise transport):
//   First encrypted msg (edge→server):
//     {"type":"auth","deviceId":"dev_...","secret":"..."}
//   Then v2 control messages (JSON). The bridge knows ONE identifier:
//   `sessionId` (UUID it mints when a PTY is spawned via a RUN that omits
//   `sessionId`). It has no notion of TODOs — that mapping lives in the
//   backend. `blockId` rides on RUN frames as an RPC correlation key.
//   A RUN without `sessionId` is one-shot: the PTY auto-closes on STEP_DONE.
//   STEP_AWAITING_INPUT only parks the *step* (resumable by pid while the
//   backend still holds the pending run); it never makes the shell persistent.
//     → {"type":"identity","data":{...}}
//     ← {"type":"run","sessionId":"uuid"?,"blockId":"...","cmdB64":"...","cwd":"...","timeoutMs":N,"noInput":bool?,"detached":bool?}
//     → {"type":"run_started","sessionId":"uuid","blockId":"...","shellPid":N,"created":bool,"cwd":"..."}
//     → {"type":"output","sessionId":"uuid","blockId":"...","data":"base64"}
//     → {"type":"step_awaiting_input","sessionId":"uuid","blockId":"...","shellPid":N,"passwordPrompt":bool,"reason":"probe"|"timeout"|"detach","stdinWaiter":"cmdline"?}
//         stdinWaiter: raw process tree under the shell, "<indent>└ <cmdline>  <wchan>" per line (Linux) — names the prompt even when its output went to /dev/null
//     → {"type":"step_done","sessionId":"uuid","blockId":"...","shellPid":N,"exitCode":N|null,"timedOut":bool}
//     ← {"type":"input","sessionId":"uuid","data":"base64","requestId":"...","timeoutMs":N?}  // empty data = peek; timeoutMs re-arms the step deadline   // resumes a step waiting on stdin
//     ← {"type":"detach","sessionId":"uuid","requestId":"..."}                  // user detach: park the running step (→ step_awaiting_input)
//     → {"type":"ack","requestId":"..."}                            // success reply for input
//     → {"type":"exit","sessionId":"uuid","blockId":"...","code":N}
//     ↔ {"type":"error","sessionId":"uuid","blockId":"...","code":"ERR","message":"..."}
//     ← {"type":"grant","grant":"<token>"}                          // user-signed leave to act here (grant.h)
//   Payload-wrapped (generic function dispatch, shared with agent↔edge):
//     ← {"type":"FUNCTION_CALL_REQUEST_AGENT","payload":{"requestId","functionName","args",...}}
//     → {"type":"FUNCTION_CALL_RESULT_AGENT","payload":{"requestId","success","result"|"error",...}}
//   Bridge implements:
//     • `scan_tools`     — args.entries = "<key>\t<b64_versionCmd>\t<b64_statusCmd>\n…";
//                          result = installed-tools dict.
//     • `write_file_b64` — args = {path, dataB64, offset?, truncate?};
//                          result = {bytesWritten, totalSize}.

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE          // memmem (Linux glibc); harmless on musl/Darwin

#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <winsock2.h>   // WSAPoll, struct pollfd, POLL* — must precede windows.h
#  include <windows.h>
#  include <direct.h>     // _mkdir
#  include <io.h>         // _open/_write/_lseeki64/_chsize_s
#  include <fcntl.h>      // _O_WRONLY/_O_CREAT/_O_BINARY/_O_APPEND
#  include <sys/stat.h>   // _S_IREAD/_S_IWRITE
#  define poll WSAPoll
#  ifdef _MSC_VER            // MSVC CRT: no ssize_t / S_ISDIR (mingw has both)
typedef long long ssize_t;
#    ifndef S_ISDIR
#      define S_ISDIR(m) (((m) & _S_IFMT) == _S_IFDIR)
#    endif
#  endif
// Portable byte-substring search: glibc has memmem; mingw/MSVCRT does not.
static void *memmem_compat(const void *h, size_t hl, const void *n, size_t nl) {
    if (nl == 0) return (void *)h;
    if (hl < nl) return NULL;
    const uint8_t *hp = h, *np = n;
    for (size_t i = 0; i + nl <= hl; i++) {
        if (hp[i] == np[0] && memcmp(hp + i, np, nl) == 0) return (void *)(hp + i);
    }
    return NULL;
}
#  define memmem(h, hl, n, nl) memmem_compat((h), (hl), (n), (nl))
#else
#  include <dirent.h>       // sweep_run_dir
#  include <fcntl.h>
#  include <poll.h>
#  include <pwd.h>          // getpwnam/getpwuid for ~user expansion
#  include <signal.h>       // kill() for --kill takeover
#  include <sys/file.h>     // flock
#  ifdef __APPLE__
#    include <libproc.h>      // proc_pidinfo: a --kill holder's parent
#  endif
#  include <sys/resource.h>
#  include <unistd.h>
#endif

#include "args.h"      // ketopt + cli_usage helpers
#include "identity.h"  // BRIDGE_VERSION
#include "identity_server.h"
#include "file_server.h"
#include "json.h"
#include "noise.h"     // noise_random
#include "noise_ws.h"
#include "ws.h"
#include "jobs.h"
#include "preview.h"
#include "preview_ws.h"
#include "preview_tcp.h"
#include "pty.h"
#include "pty_pool.h"
#include "subcmd.h"
#include "tools.h"
#include "update.h"
#include "policy.h"
#include "grant.h"
#include "cloud_ssh.h"
#include "login.h"
#include "adb_relay.h"
#include "shell_relay.h"
#include "cdp_local.h"
#include "keep_awake.h"
#include "bg_task.h"

// Expand a leading `~` / `~/rest` / `~user/rest` to an absolute path, matching
// what /bin/sh would do for shell commands (write_file_b64 bypasses the shell,
// so it must expand the tilde itself). Returns a malloc'd string the caller
// frees, or NULL when no expansion applies (path used as-is).
static char *bridge_expand_tilde(const char *p) {
    if (!p || p[0] != '~') return NULL;
    const char *rest = p + 1;                 // after '~'
    const char *home = NULL;
#ifdef _WIN32
    if (*rest != '\0' && *rest != '/' && *rest != '\\') return NULL;  // no ~user on Windows
    home = getenv("USERPROFILE");
    if (!home || !*home) return NULL;
#else
    char namebuf[256];
    if (*rest == '\0' || *rest == '/') {       // ~ or ~/...
        home = getenv("HOME");
        if (!home || !*home) {
            struct passwd *pw = getpwuid(getuid());
            home = pw ? pw->pw_dir : NULL;
        }
    } else {                                   // ~user or ~user/...
        const char *slash = strchr(rest, '/');
        size_t nlen = slash ? (size_t)(slash - rest) : strlen(rest);
        if (nlen == 0 || nlen >= sizeof(namebuf)) return NULL;
        memcpy(namebuf, rest, nlen);
        namebuf[nlen] = '\0';
        struct passwd *pw = getpwnam(namebuf);
        if (!pw) return NULL;
        home = pw->pw_dir;
        rest = slash ? slash : rest + nlen;    // remainder starts at '/' (or empty)
    }
    if (!home || !*home) return NULL;
#endif
    size_t hlen = strlen(home), rlen = strlen(rest);
    char *out = malloc(hlen + rlen + 1);
    if (!out) return NULL;
    memcpy(out, home, hlen);
    memcpy(out + hlen, rest, rlen + 1);
    return out;
}

// ── Defaults ────────────────────────────────────────────────────────────────

#define DEFAULT_HOST         LOGIN_DEFAULT_BACKEND_HOST
// Plain HTTP port — bridge has no TLS client; Noise provides end-to-end crypto.
#define DEFAULT_PORT         80
#define DEFAULT_PATH         "/ws/v2/bridge"
// NULL lets the platform PTY resolver pick the same shell reported by identity.
#define DEFAULT_SHELL        NULL
#define BUF_SIZE             4096
// Soft cap on concurrent PTYs. Overridable at runtime via BRIDGE_MAX_SESSIONS;
// see `g_max_sessions` and `resolve_max_sessions()`. Each slot is ~4.5 KB in
// the bridge plus one shell process + PTY pair in the kernel — the real
// ceiling is the fd limit (see `bump_fd_limit()`), not RAM.
#define DEFAULT_MAX_SESSIONS 256
#define SESSION_ID_LEN       36
#define BLOCK_ID_CAP         64
#define MODEL_ID_CAP         128   // model slugs: id charset plus ":" and "/"
#define MAX_MSG              (64 * 1024)   // outbound frame (peer's receive cap)
#define RUN_PATH_CAP         300           // staged RUN file base path (run_dir + name)


// ── Session ─────────────────────────────────────────────────────────────────

// Per-step sentinel envelope (bridge owns this; backend never sees raw bytes).
//   Wrapper:    trap : INT; ( <user-cmd>\n); __RC=$?; printf '\n<sentinel>:%d:\n' "$__RC"\n
//   The user command runs in a subshell so ^C (SIGINT to the fg pgrp) kills it
//   and the *outer* shell survives (trap) to print the sentinel with rc=130.
//   A brace group would die with the shell and the step would never settle.
//   Sentinel:   __BRIDGE_STEP_<32 hex>__   → 16 + 32 + 2 = 50 chars; pad to 64.
#define SENTINEL_CAP   64
// Upper bound: previous read may have left up to (sentinel_len - 1) bytes in
// the tail; the next read appends ≤ BUF_SIZE bytes. SENTINEL_CAP overshoots
// `sentinel_len - 1` and rounds the buffer to a power of two.
#define TAIL_CAP       (BUF_SIZE + SENTINEL_CAP)
// Trailing OUTPUT bytes retained to recognise a prompt (see session.otail /
// output_tail_is_prompt). Only the last line matters; 256 covers a wrapped
// question with room to spare.
#define PROMPT_TAIL_CAP 256

// ── Output policy (mirrors packages/shared-fbe/src/outputLimits.ts) ──
// The bridge owns ALL shell-output management for the RUN path now: it streams
// the head live, goes silent once the head fills, rolls a tail, and emits a
// truncation notice + tail at STEP_DONE. The backend is a dumb relay that just
// concatenates OUTPUT bytes. (size_t)-1 means "no limit" (raw / full head).
#define OB_NOLIMIT      ((size_t)-1)
#define OB_STREAM_FIRST 10000              // chars kept/streamed from the start
#define OB_STREAM_LAST  10000              // chars kept from the end (tail)
#define OB_RUN_CAP      (256 * 1024)       // absolute ceiling (full mode)
// Bytes the head may stream for free (redraws, escapes, `\r`: sent, but not
// counted as effective). Without a budget a command that only redraws
// (`CSI 1A CSI 0K` in a loop: 14 MB in one step) never fills the head and
// streams forever. Past it the head closes and the collapsed tail takes over.
#define OB_HEAD_FREE_CAP OB_RUN_CAP
#define OB_LINE_LEN     2000               // bash output per-line limit
// Tail buffer: 2x OB_STREAM_LAST so ob_tail_push_raw appends without shifting
// until the buffer fills, then compacts once back to last_limit (amortized O(1)
// per byte instead of shifting ~10 kB on every line).
#define OB_TAIL_CAP     (OB_STREAM_LAST * 2)
// Current (unterminated) tail line, collapsed. Longer lines lose their overflow.
#define OB_TCUR_CAP     4096

// ── Carriage-return / cursor collapse (mirrors collapseCarriageReturns in
// packages/shared-fbe/src/outputLimits.ts) ──
// Progress bars and spinners redraw one line in place via `\r` or CSI `G`
// (cursor to column 1) + CSI `K` (erase line): npm emits ~10 bytes per frame,
// thousands of frames per install. A terminal shows one line; the output
// policy must count what a terminal would show, not every frame, or a 30s
// install fills the 10k head with spinner junk and pushes the real log into
// the truncated tail. The head is still streamed raw (the frontend renders
// the live redraws; the backend collapses the final stdout) — only the
// accounting and the tail buffer see the collapsed view.
typedef struct {
    uint8_t st;      // 0 text, 1 ESC, 2 CSI, 3 OSC, 4 OSC+ESC
    uint8_t csi[8];  // CSI parameter bytes (enough for "1", "0", "?25")
    uint8_t csi_len;
} cr_tok_t;
typedef enum { CR_TEXT, CR_NL, CR_CR, CR_ERASE, CR_ESC } cr_act_t;

// ── OUTPUT frame coalescing ──
// Batch PTY bytes into fewer, larger OUTPUT frames (see send_output_bytes).
// The main loop already ticks at ≤50ms, so the age check is free.
#define OUT_FLUSH_BYTES (16 * 1024)
#define OUT_FLUSH_MS    100
#define OUT_BUF_CAP     (OUT_FLUSH_BYTES + BUF_SIZE)  // one read of slack past the trigger

typedef struct {
    size_t head_limit;   // min(firstLimit, hardCap); stream live until reached
    size_t last_limit;   // min(lastLimit, hardCap - head_limit); rolling tail
    size_t line_limit;   // per-line width cap (OB_NOLIMIT = full-width)
    size_t head_len;     // bytes already streamed into the head
    size_t head_raw;     // bytes sent by ob_emit_capped; head_raw - head_len = the free ones (≤ OB_HEAD_FREE_CAP)
    size_t total_len;    // total RUN output bytes seen
    int    truncated;    // head filled and more arrived
    int    notice_sent;  // truncation notice already emitted
    // Streaming line-width state (head phase): suppress bytes past line_limit on
    // the current line; emit " ...[+N chars]" when the newline arrives.
    size_t col;          // terminal column within the current line (head stream)
    size_t line_len;     // visible length of the current head line
    size_t line_charged; // high-water mark of line_len already counted as effective
    size_t line_dropped; // bytes dropped on the current (over-long) line
    cr_tok_t head_tok;   // escape tokenizer for the head stream
    // Rolling tail of the last `last_limit` EFFECTIVE bytes (holds up to 2x
    // until ob_tail_flush trims the slack): completed lines are stored
    // collapsed (see cr_tok_t); the current line builds in tcur.
    uint8_t tail[OB_TAIL_CAP];
    size_t  tail_len;
    uint8_t tcur[OB_TCUR_CAP];
    size_t  tcur_len, tcur_col, tcur_charged;
    cr_tok_t tail_tok;
    // >0: the RUN ended in `| tail -N` that the bridge stripped (see
    // strip_trailing_tail). Nothing streams; ob_finish emits the last N lines
    // of the rolling tail instead of the truncation notice.
    long   tail_lines;
    int    tail_wrapped; // rolling tail dropped bytes (oldest lines are gone)
} out_policy_t;


// ── ConPTY VT stripper (Windows) ────────────────────────────────────────────
// conhost re-renders the screen, so it injects escape sequences at ARBITRARY
// byte offsets — including into the middle of our sentinel
// (`__BRIDGE_STEP_485cc738f<ESC>[?25l4ef35d…`), which breaks the scan and
// leaks the result line into OUTPUT. RUN output is consumed by an agent, not
// a terminal, so the sequences carry no information: strip them before any
// scanning. Stateful (a sequence may straddle read() boundaries).
typedef enum {
    VT_TEXT = 0,   // ordinary bytes
    VT_ESC,        // saw ESC, awaiting the sequence type
    VT_CSI,        // ESC [ … final byte in 0x40..0x7E (no parameters yet)
    VT_CSI_COL1,   // ESC [ 1 or ESC [ 0 — a "G" here is cursor-to-column-1
    VT_CSI_OTHER,  // ESC [ <other parameters>
    VT_OSC,        // ESC ] … terminated by BEL or ST
    VT_OSC_ESC,    // inside OSC, saw ESC (expecting the ST backslash)
    VT_CHARSET,    // ESC ( / ) / * / + <one byte>
} vt_state_t;
typedef enum { SESS_IDLE = 0, SESS_RUNNING } sess_state_t;

typedef struct {
    int active;
    // PTY identity. UUID v4 minted by the bridge whenever a RUN spawns a
    // fresh PTY. Authoritative routing key; the bridge looks up sessions by
    // this.
    char session_id[SESSION_ID_LEN + 1];
    bridge_pty_t pty;
    // One-shot: the RUN that spawned this session omitted `sessionId`, so
    // the bridge owns lifecycle and closes the PTY on STEP_DONE — also after
    // a park (STEP_AWAITING_INPUT): the agent may resume/peek/kill by pid
    // while the step is in flight, but once STEP_DONE settles it the backend
    // drops the run and nothing can address the shell any more. Keeping it
    // alive there leaked one idle bash per timed-out RUN (Windows: every
    // slow snapshot script) until the box ran out of CPU.
    int one_shot;

    // Working dir the PTY was spawned in (the explicit RUN `cwd` or the
    // <tmpdir>/todoforai default from resolve_default_cwd). Echoed in
    // RUN_STARTED so the backend/UI can show the real cwd — the bridge is
    // the only side that knows the resolved default (it depends on remote
    // $TMPDIR). Set once at spawn; persistent sessions keep their dir.
    char cwd[1024];

    // Opaque echo label set from RunMessage.todoId. Bridge never interprets
    // it — just stashes it on the session and echoes it on every related
    // frame so the backend's OUTPUT/EXIT/ERROR routing is self-describing.
    char todo_id[BLOCK_ID_CAP + 1];
    size_t todo_id_len;

    // Agent settings id of the calling TODO. Exported as
    // TODOFORAI_AGENT_SETTINGS_ID in this PTY's wrapper env so a tfa-* child
    // inherits the parent agent. Cleared when RUN sends an empty value.
    char agent_settings_id[BLOCK_ID_CAP + 1];
    size_t agent_settings_id_len;

    // Model of the calling run ("provider:author/model" or an alias). Exported
    // as TODOFORAI_MODEL_ID so a tfa-* child can pick a different vendor.
    // Same set/clear semantics as agent_settings_id.
    char model_id[MODEL_ID_CAP + 1];
    size_t model_id_len;

    // Tab that started this TODO's run, and its kind hint. Exported as
    // TODOFORAI_FRONTEND_ID / _KIND so tfa-surface has a default target.
    // Same semantics as the two above: absent ⇒ keep, empty ⇒ clear.
    char frontend_id[BLOCK_ID_CAP + 1];
    size_t frontend_id_len;
    char frontend_kind[BLOCK_ID_CAP + 1];
    size_t frontend_kind_len;

    // Group tag of the calling TODO. Exported as TODOFORAI_GROUP_ID so a
    // todoforai-cli child inherits the parent's group. Same set/clear
    // semantics as agent_settings_id.
    char group_tag[BLOCK_ID_CAP + 1];
    size_t group_tag_len;

    // Project id of the calling TODO. Exported as TODOFORAI_PROJECT_ID so
    // CLI children (card CRUD, show) resolve the project without a flag.
    // Same set/clear semantics as group_tag.
    char project_id[BLOCK_ID_CAP + 1];
    size_t project_id_len;

    // ConPTY VT stripper state (see vt_state_t). Carries across reads so a
    // sequence split by a read() boundary is still removed.
    vt_state_t vt;

    // Per-step begin drain -------------------------------------------------
    // POSIX disables PTY echo via termios and blanks PS1/PS2 in the child's
    // env, but ConPTY has no host-side ECHO toggle and `stty -echo` only
    // works for shells that echo themselves (Git Bash); busybox-w32 and
    // cmd.exe let conhost echo, so prompt + the echoed wrapper (exports,
    // API token!) would leak into OUTPUT. Fix (platform-neutral): every RUN
    // wrapper starts by printing a fresh begin sentinel, and every byte read
    // is DROPPED until that sentinel's line has passed — so shell startup
    // noise, prompts and echoed input can never reach OUTPUT.
    int    draining_begin;                // 1 ⇒ discard output up to begin line
    char   begin_sentinel[SENTINEL_CAP];  // __BRIDGE_BEGIN_<32 hex>__
    size_t begin_len;
    size_t begin_dropped;                 // bytes dropped so far (fail-safe cap)

    // RUN state machine ----------------------------------------------------
    // PTY echo is disabled at spawn, so the wrapper command line never
    // appears in OUTPUT and the sentinel scan is unambiguous.
    sess_state_t state;
    // Windows last-resort: shell resolved to cmd.exe (no POSIX shell yet —
    // busybox provisioning pending/failed). RUN still works via a cmd-dialect
    // wrapper (`echo <sentinel>:%ERRORLEVEL%` on its own line) so the agent
    // can e.g. install Git Bash itself; every step's output carries a notice.
    // Env exports (TODOFORAI_*, PAGER) are skipped in this mode.
    int cmd_mode;
    char sentinel[SENTINEL_CAP];
    size_t sentinel_len;
    // Base path of this step's staged files (stage_run_files): `<base>.cmd`
    // holds the command, `<base>.sh` the wrapper. Deleted when the step ends.
    // Empty when nothing is staged.
    char wrapper_path[RUN_PATH_CAP];
    // Per-step routing (echoed in OUTPUT/STEP_DONE while running).
    // Stream id of the local client that started this session (shell_relay.h `run`); 0 = the backend.
    // Every frame about the session goes to it, and the session ends with it.
    uint32_t local;
    char run_token[80];
    char run_block_id[BLOCK_ID_CAP + 1];
    size_t run_block_id_len;
    int64_t deadline_ms;                 // 0 = no deadline
    // Rolling buffer for the trailing sentinel_len bytes (sentinel may span
    // read() chunks).
    uint8_t tail_buf[TAIL_CAP];
    size_t  tail_len;
    // Last bytes actually emitted as OUTPUT, kept to judge whether the stream
    // ends mid-line on something question-shaped (see output_tail_is_prompt).
    // Corroborates the awaiting-input probe where the OS can't say what a
    // sleeping task is blocked on. Reset per step.
    uint8_t otail[PROMPT_TAIL_CAP];
    size_t  otail_len;
    // LRU key for idle-session eviction. SESS_RUNNING is never evicted.
    int64_t last_active_ms;
    // Awaiting-input probe: poll wchan every PAUSE_POLL_MS (BG_PAUSE_POLL_MS
    // once in the background), fire after PAUSE_CONFIRM_TICKS consecutive
    // `blocked` ticks. Resumption resets implicitly.
    int64_t last_pause_poll_ms;
    int     pause_consec_ticks;
    // Step handed back to the backend (STEP_AWAITING_INPUT sent) while the
    // shell keeps running. Suppresses the probe and repeat detaches until
    // input resumes the step or it finishes.
    int     parked;
    // RUN said noInput: nothing will ever be typed at this step, so the
    // awaiting-input probe is off and it runs to exit or timeout. Set per
    // RUN (a persistent session may alternate). See RunMessage.noInput.
    int     no_input;
    // Stamp after bridge_pty_write_all; probe waits INPUT_GRACE_MS past it to
    // avoid false-pause during the trailing line-discipline drain.
    int64_t last_input_ms;

    // Per-RUN output policy (head/tail cut + line cap). Reset on each RUN.
    out_policy_t ob;

    // OUTPUT coalescing (see send_output_bytes/flush_output). Bytes wait here
    // until OUT_FLUSH_BYTES or OUT_FLUSH_MS, or until a terminal frame flushes.
    uint8_t obuf[OUT_BUF_CAP];
    size_t  obuf_len;
    int64_t obuf_since_ms;  // 0 = empty; else when the oldest byte was queued

    // Background task (bg_task.h). `bg` = the step was handed off: the
    // backend's RUN is settled (STEP_BACKGROUND), the session stays
    // SESS_RUNNING, output goes to the .output file instead of OUTPUT frames,
    // .input is polled into the PTY, and the sentinel yields TASK_EXIT.
    int       bg;
    int       bg_on_park;       // RUN asked: park ⇒ become a task, not STEP_AWAITING_INPUT
    struct bg_exit_sink *bg_sink; // set only while send_task_exit replays the log: OUTPUT bytes land here
    int       bg_awaiting;      // last awaitingInput reported (TASK_STATE)
    int64_t   bg_await_mark_ms; // last_active_ms when awaiting was reported: only PTY I/O after it ends the wait
    int       bg_killed;        // TASK_KILL received
    int64_t   bg_kill_at_ms;    // SIGKILL deadline after the ^C of a TASK_KILL; 0 = none
    int64_t   bg_started_wall;  // epoch ms, startedAt
    // Chat message + block of the RUN that became this task: echoed on every
    // task frame so the backend/UI can address the block without a lookup.
    char      bg_chat_msg[BLOCK_ID_CAP + 1];
    char      bg_chat_blk[BLOCK_ID_CAP + 1];
    int64_t   bg_started_mono;
    int64_t   bg_in_poll_ms;
    bg_task_t bgt;
    // What the step printed before it became a task (bg_on_park steps): the
    // head of the .output file, so the file is the whole log. Heap, lazy,
    // last BG_PRE_CAP bytes. Freed at handoff / run_finish.
    uint8_t  *bg_pre;
    size_t    bg_pre_len;
    int       bg_pre_dropped;
} session_t;

// Does the emitted output end on an unanswered question? A program that wants
// input prints a prompt and leaves the cursor on it: the stream ends WITHOUT a
// newline, and the last line reads like a question. Anything that merely went
// quiet (download, build, wait on a child) has ended its last line normally.
//
// This is the corroboration for probe result 2 on platforms that cannot say
// what a sleeping task is blocked on (all of macOS; setuid children on Linux).
// Deliberately narrow: a missed prompt costs the deadline (the step parks at
// timeout anyway), a false one interrupts a healthy command.
//
// Returns 0 = not a prompt, 1 = question, 2 = secret (password/passphrase).
// The tail is also the ONLY password signal a RUN step has: RUN spawns its PTY
// with ECHO already off (sentinel scanning needs it), so the echo-off
// transition bridge_pty_probe_blocked reports is invisible here by construction.
static int output_tail_is_prompt(const session_t *s) {
    size_t n = s->otail_len;
    if (n == 0) return 0;
    // A line ending held back in tail_buf (sentinel_holdback_sep) still ends the line.
    if (s->tail_len > 0 && (s->tail_buf[0] == '\n' || s->tail_buf[0] == '\r')) return 0;

    // Trailing spaces are part of the prompt ("Password: "), not a terminator.
    while (n > 0 && (s->otail[n - 1] == ' ' || s->otail[n - 1] == '\t')) n--;
    if (n == 0) return 0;
    // Cursor moved to a fresh line ⇒ nothing is waiting on this line.
    if (s->otail[n - 1] == '\n' || s->otail[n - 1] == '\r') return 0;

    size_t start = n;
    while (start > 0 && s->otail[start - 1] != '\n' && s->otail[start - 1] != '\r') start--;
    const char *line = (const char *)s->otail + start;
    size_t line_len = n - start;
    if (line_len == 0 || line_len > 200) return 0;  // a long unterminated line is a progress bar

    char low[201];
    for (size_t i = 0; i < line_len; i++) {
        char c = line[i];
        low[i] = (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
    }
    low[line_len] = '\0';

    // A secret is asked for by name — the words are what turns echo off.
    static const char *const secret_words[] = { "password", "passphrase", "secret", NULL };
    for (int i = 0; secret_words[i]; i++) if (strstr(low, secret_words[i])) return 2;

    // Ends on punctuation that invites an answer: "Continue?",
    // "Ok to proceed? (y)", "Overwrite [y/N]", "Choose >", "Username:".
    char last = line[line_len - 1];
    if (last == ':' || last == '?' || last == '>' || last == ')' || last == ']') return 1;

    // Or says so in words, case-insensitively, anywhere on the line.
    static const char *const words[] = { "username", "y/n", "yes/no", "[y", "(y", NULL };
    for (int i = 0; words[i]; i++) if (strstr(low, words[i])) return 1;
    return 0;
}

// 2 ticks × 250 ms ⇒ ~250-500 ms latency, FP rate ~1-2%.
#define PAUSE_POLL_MS        250
#define PAUSE_CONFIRM_TICKS  2
// A background task is probed on every 4th tick: nobody is watching it live
// (its wait wakes the agent, seconds either way), and tasks pile up — each
// probe is a handful of /proc reads for as long as the task lives.
#define BG_PAUSE_POLL_MS     1000
// Grace after write covers the ldisc drain (~tens of ms on Linux n_tty);
// stays well below PAUSE_POLL_MS*PAUSE_CONFIRM_TICKS so prompt latency is unaffected.
#define INPUT_GRACE_MS       500
// Probe result 2 = sleeper the OS can't explain (Linux: ptrace-opaque
// sudo/snap/apt as root; macOS: everything, no wait channel): could be a
// password prompt or a socket/timer wait. Two corroborations are required
// before parking on it: this much PTY silence (no output, no input) AND the
// output ending on a prompt-shaped line (output_tail_is_prompt). Silence alone
// parked `sudo snap install` mid-download on Linux and, on macOS, every
// command longer than ~0.5s — `npm install` was Ctrl-C'd during registry
// fetches and reported as "stopped at an interactive prompt".
#define OPAQUE_QUIET_MS      2000
// A background task's wait wakes the agent (a turn, not a pill): the weak
// signal needs longer silence there. A REPL asking still shows up in seconds.
#define BG_OPAQUE_QUIET_MS   8000
// Shell function prepended to every POSIX RUN: `sudo` → `sudo -A` so the
// password prompt goes through $SUDO_ASKPASS (a plain tty read the probe
// sees in one tick) instead of sudo's own opaque /dev/tty read. Only when
// the env var is set (bridge_ensure_askpass succeeded); -A with a cached
// credential or NOPASSWD is a no-op. `-S`/`--stdin` (piped password)
// conflicts with -A: any such flag before `--` passes the call through
// untouched (an operand like `-u root` is skipped, not treated as the end
// of options). Subshell body: the loop variable dies with it, and `exec`
// bypasses the function itself, so no `command`/recursion dance.
#define SUDO_ASKPASS_FN \
    "[ -n \"$SUDO_ASKPASS\" ] && sudo() ( for a; do case $a in --) break;; --stdin|-S|-[!-]*S*) exec sudo \"$@\";; esac; done; exec sudo -A \"$@\" ); "


// Windows only: `nohup PROG…` / `setsid PROG…` in a RUN would not survive the
// step — the one-shot job object is terminated and the ConPTY closed at
// STEP_DONE, and both reach a backgrounded child whatever the shell did.
// Shadow them with functions that hand the launch to `<bridge> __detach`
// (pty_win.c), which spawns PROG outside the job and console with the
// shell's env, cwd and redirects, so the POSIX idiom just works. `%s` is the
// bridge's own path, single-quoted. Written `nohup X &`, the helper runs in
// the background while the wrapper may already print its sentinel; the
// launch is one CreateProcess (~ms) against a STEP_DONE round trip, and the
// job is only terminated once the step is reported, so in practice it wins.
// `… | tail -N` prints nothing until EOF: tee the pipe through `__live` so the
// chat block shows lines meanwhile (display-only, the result is tail's). Only a
// pipe on stdin and a whitelist of last-N/quiet options (`+N` already streams); a file arg, -f, a redirect,
// a TTY or no block → the real tail untouched. `%s` = the bridge, quoted.
// (Windows: `[ -p ]` is false for MSYS/busybox pipes, so there it only checks
// that stdin isn't a terminal.)
#ifdef _WIN32
#  define TAIL_PIPE_TEST "! [ -t 0 ]"
#else
#  define TAIL_PIPE_TEST "[ -p /dev/stdin ]"
#endif
#define TAIL_SHIM_FMT \
    "tail() { __n=; if " TAIL_PIPE_TEST " && [ -n \"$TODOFORAI_BLOCK_ID\" ]; then __n=1; for __a; do " \
    "if [ \"$__n\" = arg ]; then case $__a in [0-9]*) __n=1 ;; *) __n=; break ;; esac; continue; fi; " \
    "case $__a in -n|-c) __n=arg ;; -[0-9]*|-n[0-9]*|-c[0-9]*|--lines=[0-9]*|--bytes=[0-9]*|-q|-v) ;; *) __n=; break ;; esac; done; fi; " \
    "if [ \"$__n\" = 1 ]; then '%s' __live | command tail \"$@\"; else command tail \"$@\"; fi; }; "
// Windows: route to the native command (POSIX: the tools/bin symlink).
#define WEBFETCH_SHIM_FMT "tfa-webfetch() { '%s' __cli tfa-webfetch \"$@\"; }; "
// Windows only (POSIX: the adb symlink): `adb connect "<phone>"` → the
// daemon's ADB relay (adb_relay.h); other verbs go to the real adb.
#define ADB_SHIM_FMT "adb() { case \"$1\" in connect|pair|disconnect) '%s' __adb \"$@\" ;; *) command adb \"$@\" ;; esac; }; " \
    TAIL_SHIM_FMT
#ifdef _WIN32
// tfa-cat, adb: POSIX gets PATH symlinks (bridge_link_tool); Windows has no
// symlinks for us, so a function (bash/busybox accept the hyphen).
#  define DETACH_SHIM_FMT "nohup() { '%s' __detach \"$@\"; }; setsid() { nohup \"$@\"; }; " \
    "tfa-cat() { '%s' __cat \"$@\"; }; tfa-skill() { '%s' __skill \"$@\"; }; " \
    "tfa-search() { '%s' __cli tfa-search \"$@\"; }; tfa-question() { '%s' __cli tfa-question \"$@\"; }; " \
    "tfa-show() { '%s' __cli tfa-show \"$@\"; }; tfa-settings() { '%s' __cli tfa-settings \"$@\"; }; " \
    "tfa-memory() { '%s' __cli tfa-memory \"$@\"; }; tfa-surface() { '%s' __cli tfa-surface \"$@\"; }; " \
    "tfa-files() { '%s' __cli tfa-files \"$@\"; }; tfa-imagegen() { '%s' __cli tfa-imagegen \"$@\"; }; " \
    "tfa-videogen() { '%s' __cli tfa-videogen \"$@\"; }; tfa-music() { '%s' __cli tfa-music \"$@\"; }; " \
    "tfa-stt() { '%s' __cli tfa-stt \"$@\"; }; tfa-tts() { '%s' __cli tfa-tts \"$@\"; }; tfa-speech() { '%s' __cli tfa-speech \"$@\"; }; tfa-sfx() { '%s' __cli tfa-sfx \"$@\"; }; " \
    "tfa-treg() { '%s' __cli tfa-treg \"$@\"; }; tfa-device() { '%s' __cli tfa-device \"$@\"; }; tfa-classify() { '%s' __cli tfa-classify \"$@\"; }; tfa-messenger() { '%s' __cli tfa-messenger \"$@\"; }; " \
    "tfa-summary() { '%s' __cli tfa-summary \"$@\"; }; tfa-review() { '%s' __cli tfa-review \"$@\"; }; tfa-explore() { '%s' __cli tfa-explore \"$@\"; }; tfa-handoff() { '%s' __cli tfa-handoff \"$@\"; }; tfa-wait() { '%s' __cli tfa-wait \"$@\"; }; " WEBFETCH_SHIM_FMT ADB_SHIM_FMT
#endif

typedef struct {
    ws_t ws;
    noise_ws_t noise;
    const char *device_id;
    const char *device_secret;
    // Login-less mayfly auth: when set, the auth frame carries this
    // short-lived, todo-scoped token instead of device credentials — no
    // `login`, no credentials.json, no Device row. The CLI minted it from the
    // user's API key (cli.mayfly.token) so the durable key stays out of this
    // process entirely. Only meaningful together with `mayfly`.
    const char *session_token;
    const char *user_email;  // for the auth banner; points into main()'s saved_creds
    // Loopback 127.0.0.1:identity_port listener answering GET /identity so a
    // web frontend on this machine learns our device id (identity_server.h).
    // Invalid fd while the port is taken (a predecessor still shutting down,
    // the bun edge); retried on each (re)connect, never fatal.
    ws_fd_t identity_fd;
    uint16_t identity_port;  // 43127 for prod, 43128 for a local/dev backend
    adb_relay_t adb;         // loopback adb relays (adb_relay.h)
    preview_ws_relay_t preview_ws; // live_preview WebSocket relay (preview_ws.h)
    preview_tcp_relay_t preview_tcp; // live_preview raw TCP relay (preview_tcp.h)
    shell_relay_t shell;     // tfa-cat / __live → backend (shell_relay.h)
    // Mayfly mode (--mayfly <todoId>): ephemeral, task-scoped session. Auths
    // with the normal saved credentials but registers backend-side under the
    // in-memory id `mayfly-<todoId>` — never as the persistent device row —
    // so it can run alongside the normal bridge and is invisible to other
    // TODOs. Keyed by the todo itself (scramjet pattern): only that todo's
    // dispatch ever resolves it, and reconnects land in the same session slot.
    int  mayfly;
    // The spawning CLI's pid. A mayfly is meaningless past its CLI: the todo is
    // scoped to this session alone, so if the CLI is SIGKILLed (no handler ran
    // to stop the run or us) we must not linger as an orphan the agent keeps
    // driving. Checked each loop tick; 0 = not tracked (Windows, hand-run).
    long mayfly_parent_pid;
    char mayfly_todo_id[40];     // the todo this session is scoped to (CLI-minted)
    // Stable across reconnects; a new process generates a new lease.
    char mayfly_lease[33];
    char mayfly_workspace[1024]; // absolute cwd at startup — the task's workspace root
    int done;
    int rc;
    // Defer identity until auth round-trip settles: backend awaits
    // validateDevice() async, so a TCP-coalesced 2nd frame is rejected.
    int identity_sent;
    // Set on the first decrypted server frame AFTER auth was sent — the only
    // proof the server accepted our credentials. The "✓ Authenticated" banner
    // keys off this, never off merely having SENT the auth frame (which used
    // to print a lying banner right before a 4401).
    int auth_confirmed;
    int64_t auth_sent_ms;

    // Bearer (dst_… 64 hex) from backend post-auth. Exported as
    // TODOFORAI_API_TOKEN to PTY children (tfa-* auth without the user
    // shipping a real API key). Refresh = reconnect.
    char subagent_token[80];
    // Local `run` clients (shell_relay.h): how many are connected, and the one whose frame is being handled.
    int local_open;
    uint32_t local_now;
    const char *local_token;

    // Bridge's HTTP API URL, exported as TODOFORAI_API_URL so child CLIs
    // route to the SAME backend that minted the token.
    char api_url[320];

    // Self-update, armed by `latestBridge` on the token push. The swap waits
    // for every PTY to go idle, so an update never kills a running command.
    int update_pending;

    uint16_t close_code;
    int      got_close_frame;
    char     close_reason[128];
    char     err_msg[160];

    // Off-loop workers (tool scan, preview fetch) — see jobs.h.
    bridge_jobs_t jobs;

    // Native cloud SSH (cloud_ssh.h): capability decided once in main();
    // `pinned` = this connection authenticates the server by a stored key.
    int cloud_ssh;
    int pinned;

    session_t *sessions;     // heap, length = g_max_sessions
    // Awaiting-input probe tick: all sessions are probed in the same loop
    // pass so they share one /proc scan (bridge_pty_probe_share).
    int64_t  probe_tick_ms;
    uint8_t  pty_buf[BUF_SIZE];

    uint8_t  msg_buf[BRIDGE_MAX_RECV_FRAME];   // inbound plaintext (identity maxFrame)
} edge_t;

// Runtime cap, set once in main() before edge_t is allocated. All loops over
// sessions use this; never read directly before main() resolves it.
static int g_max_sessions = DEFAULT_MAX_SESSIONS;

// ── Helpers ─────────────────────────────────────────────────────────────────

// Record a fatal reason and tear down. Safe to call multiple times — first
// caller wins so the root cause survives the cascade of CLOSE/ERROR events.
static void fail(edge_t *e, const char *fmt, ...) {
    if (!e->err_msg[0]) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(e->err_msg, sizeof e->err_msg, fmt, ap);
        va_end(ap);
    }
    e->rc = 1;
    e->done = 1;
}

// Clear per-connection state between reconnect attempts. e->sessions is NOT
// touched — PTY processes survive across reconnects. run() always calls
// ws_close() + noise_ws_wipe() before returning, so the memsets here clear
// already-released structs (no leak).
static void reset_connection_state(edge_t *e) {
    memset(&e->ws, 0, sizeof(e->ws));
    memset(&e->noise, 0, sizeof(e->noise));
    e->done = 0; e->rc = 0;
    e->identity_sent = 0; e->auth_confirmed = 0; e->auth_sent_ms = 0;
    e->got_close_frame = 0; e->close_code = 0;
    e->close_reason[0] = '\0'; e->err_msg[0] = '\0';
    // Token is reissued by the backend on every reconnect; drop the stale one.
    e->subagent_token[0] = '\0';
}

static int64_t monotonic_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

static void hex_encode(char *out, const uint8_t *in, size_t n) {
    static const char H[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i*2]     = H[in[i] >> 4];
        out[i*2 + 1] = H[in[i] & 0xF];
    }
    out[n*2] = '\0';
}

// Build a UUID v4 string into out[37].
static void gen_uuid_v4(char out[37]) {
    uint8_t b[16];
    noise_random(b, 16);
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    static const char H[] = "0123456789abcdef";
    int o = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[o++] = '-';
        out[o++] = H[b[i] >> 4];
        out[o++] = H[b[i] & 0xF];
    }
    out[o] = '\0';
}

// Generate `<prefix><32 hex>__` into out (≤ SENTINEL_CAP). Returns length.
static size_t gen_sentinel_tag(char *out, size_t cap, const char *prefix) {
    uint8_t rnd[16];
    noise_random(rnd, sizeof(rnd));
    char hex[33];
    hex_encode(hex, rnd, sizeof(rnd));
    int n = snprintf(out, cap, "%s%s__", prefix, hex);
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

// Per-step result sentinel: `__BRIDGE_STEP_<32 hex>__`.
static size_t gen_sentinel(char *out, size_t cap) {
    return gen_sentinel_tag(out, cap, "__BRIDGE_STEP_");
}

// Per-step begin sentinel: `__BRIDGE_BEGIN_<32 hex>__`.
static size_t gen_begin_sentinel(char *out, size_t cap) {
    return gen_sentinel_tag(out, cap, "__BRIDGE_BEGIN_");
}

// Spawn-time best-effort echo/prompt suppression. Works on shells that echo
// themselves (Git Bash, POSIX ptys); a no-op on busybox-w32/ConPTY where
// conhost echoes. Either way the per-step begin drain removes the leftovers.
//
// POSIX Bash only: disable readline, history recording and history expansion.
// Our input is a program, not keystrokes:
// with readline on and a non-UTF-8 locale (convert-meta), every UTF-8 byte
// ≥0x80 became a Meta key — `ö` = C3 B6 = M-C M-6 → digit-argument 6, so the
// next letter was inserted 6× ("kzzzzzzssssss"), and history-motion metas
// pulled THIS init line back into a heredoc. `!` in a heredoc/string was
// eaten by history expansion. Seen on macOS /bin/sh (bash 3.2); reproduces
// on any bash with LC_ALL=C. Windows keeps readline: the wrapper is sourced
// from a file there (stage_wrapper_file), and Git Bash relies on it to echo.
static size_t build_init_line(char *out, size_t cap) {
#ifdef _WIN32
#  define NO_LINE_EDIT ""
#else
#  define NO_LINE_EDIT "[ \"$BASH_VERSION\" ] && set +o emacs +o vi +o history +H; "
#endif
    // The pager vars are also set at spawn (pty_posix.c/pty_win.c), but rc
    // files run after that and may override them — so they are re-set here,
    // once per shell, instead of in every RUN wrapper. Same effect, and on
    // Windows it is real time: MSYS bash charges ~0.32 ms per input character,
    // so those 79 bytes cost ~31 ms of every step (measured). A pooled shell
    // pays even this at pre-warm, before the RUN arrives.
    int n = snprintf(out, cap,
        "stty -echo 2>/dev/null; " NO_LINE_EDIT "PS1=; PS2=; "
        "export PAGER=cat GH_PAGER=cat GIT_PAGER=cat MANPAGER=cat SYSTEMD_PAGER=cat AWS_PAGER= "
        "AGENT_BROWSER_IDLE_TIMEOUT_MS=${AGENT_BROWSER_IDLE_TIMEOUT_MS:-1800000}\n");
#undef NO_LINE_EDIT
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

// cmd.exe variant (Windows last-resort mode): `echo off` kills the prompt.
static size_t build_init_line_cmd(char *out, size_t cap) {
    int n = snprintf(out, cap, "echo off\r\n");
    return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}


// Default cwd when RUN omits `cwd`: <tmpdir>/todoforai. Mirrors
// edge/bun/src/shell.ts so both transports behave identically when no
// workspace is configured (instead of inheriting wherever the daemon was
// launched). mkdir errors are ignored — if the dir genuinely can't be used,
// the child's chdir fails and surfaces as SPAWN_FAILED.
static const char *resolve_default_cwd(void) {
    static char path[512];
    if (path[0]) return path;
#ifdef _WIN32
    char tmp[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp), tmp);
    if (n == 0 || n >= sizeof(tmp)) { strcpy(path, "C:\\"); return path; }
    snprintf(path, sizeof(path), "%s%stodoforai", tmp, tmp[n-1] == '\\' ? "" : "\\");
    _mkdir(path);
#else
    const char *tmpdir = getenv("TMPDIR");
    if (!tmpdir || !*tmpdir) tmpdir = "/tmp";
    snprintf(path, sizeof(path), "%s/todoforai", tmpdir);
    mkdir(path, 0700);
#endif
    return path;
}

static int is_valid_uuid(const char *s, size_t len) {
    if (len != 36) return 0;
    for (size_t i = 0; i < 36; i++) {
        char c = s[i];
        int is_dash = (i == 8 || i == 13 || i == 18 || i == 23);
        if (is_dash) { if (c != '-') return 0; }
        else if (!isxdigit((unsigned char)c)) return 0;
    }
    return 1;
}

// Restrict free-form IDs (blockId) to a charset that's both shell- and
// JSON-safe so we can interpolate them raw with %s. Backend chooses these
// IDs, so the constraint is enforceable upstream.
static int is_valid_id(const char *s, size_t len) {
    if (len == 0 || len > BLOCK_ID_CAP) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) return 0;
    }
    return 1;
}

// Model slugs ("openai:openai/gpt-6-astra") add ':' and '/' — both still
// shell- and JSON-safe unquoted, so they interpolate raw like the ids.
static int is_valid_model_id(const char *s, size_t len) {
    if (len == 0 || len > MODEL_ID_CAP) return 0;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == ':' || c == '/';
        if (!ok) return 0;
    }
    return 1;
}

static session_t *find_session(edge_t *e, const char *sid, size_t sid_len) {
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (s->active && strlen(s->session_id) == sid_len &&
            memcmp(s->session_id, sid, sid_len) == 0) {
            return s;
        }
    }
    return NULL;
}

static session_t *free_slot(edge_t *e) {
    for (int i = 0; i < g_max_sessions; i++) {
        if (!e->sessions[i].active) return &e->sessions[i];
    }
    return NULL;
}

// Forward decls used by evict_lru_idle().
static void send_exit(edge_t *e, session_t *s, int code);
static void unstage_wrapper_file(session_t *s);
static void flush_output(edge_t *e, session_t *s);

// LRU eviction: when the array is full and a RUN needs a slot, SIGKILL the
// oldest SESS_IDLE session and reclaim it synchronously. SESS_RUNNING is
// never evicted — there's an in-flight step the backend is awaiting.
// Returns the reclaimed slot, or NULL if every slot is busy.
static session_t *evict_lru_idle(edge_t *e) {
    session_t *victim = NULL;
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || s->state == SESS_RUNNING) continue;
        if (!victim || s->last_active_ms < victim->last_active_ms) victim = s;
    }
    if (!victim) return NULL;
    fprintf(stderr, "LRU evict: killing %s (idle %lld ms)\n",
            victim->session_id, (long long)(monotonic_ms() - victim->last_active_ms));
    bridge_pty_signal(&victim->pty, /*SIGKILL=*/9);
    // Surface EXIT so the backend can drop its mapping. Freeing the slot now
    // (the close never blocks; the pid is reaped later) keeps the allocator simple.
    send_exit(e, victim, -9);
    bridge_pty_close(&victim->pty);
    victim->active = 0;
    unstage_wrapper_file(victim);   // a parked step still owned its files
    return victim;
}

/* Log a wire frame for BRIDGE_DEBUG_WIRE. Frames carrying a credential
 * (auth's deviceSecret, the pushed session token) are logged as a type only —
 * they are plaintext at this layer. */
static void debug_wire(const char *dir, long n, const char *s) {
    static const char *secret_keys[] = {
        "\"secret\"", "\"token\"", "\"apiToken\"", "\"apiKey\"", "\"sessionToken\"",
        "\"authorization\"", "\"cookie\"", "\"pem\"", "\"set-cookie\"", "\"setCookie\"", "\"x-api-key\"",
    };
    if (!getenv("BRIDGE_DEBUG_WIRE")) return;
    for (size_t i = 0; i < sizeof secret_keys / sizeof *secret_keys; i++)
        if (memmem(s, (size_t)n, secret_keys[i], strlen(secret_keys[i]))) {
            fprintf(stderr, "%s (%ld) <redacted: credential frame>\n", dir, n);
            return;
        }
    fprintf(stderr, "%s (%ld) %.*s\n", dir, n, (int)(n > 512 ? 512 : n), s);
}

// ── Command log ─────────────────────────────────────────────────────────────
// Everything the backend has this machine do: one line each on stderr
// (shortened) and in ~/.todoforai/logs/commands.log (whole, 0600). Always on and
// never switchable over the wire: a compromised backend must not be able to
// run commands unseen. Set only by main(), so tests don't write the real log.
#define CMDLOG_MAX_BYTES (20 * 1024 * 1024)   // then rotated to commands.log.1
static int  g_cmdlog_on;
static char g_cmdlog[1024];                   // "" = no usable home: stderr only

static void cmdlog_init(void) {
    g_cmdlog_on = 1;
    char *dir = bridge_expand_tilde("~/.todoforai/logs");
    if (!dir) return;
#ifdef _WIN32
    char *slash = strrchr(dir, '/'); *slash = '\0'; _mkdir(dir); *slash = '/'; _mkdir(dir);
#else
    char *slash = strrchr(dir, '/'); *slash = '\0'; mkdir(dir, 0700); *slash = '/'; mkdir(dir, 0700);
#endif
    int n = snprintf(g_cmdlog, sizeof g_cmdlog, "%s/commands.log", dir);
    if (n < 0 || (size_t)n >= sizeof g_cmdlog) g_cmdlog[0] = '\0';
    free(dir);
}

static void cmdlog_write(const char *line, size_t n) {
#ifdef _WIN32
    int fd = _open(g_cmdlog, _O_WRONLY | _O_CREAT | _O_APPEND | _O_BINARY | _O_NOINHERIT, _S_IREAD | _S_IWRITE);
    int ok = fd >= 0 && _write(fd, line, (unsigned)n) == (int)n;
    long long size = fd >= 0 ? _lseeki64(fd, 0, SEEK_END) : 0;
    if (fd >= 0) _close(fd);
#else
    int fd = open(g_cmdlog, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd >= 0) (void)fchmod(fd, 0600);   // also when the file was already there
    int ok = fd >= 0 && write(fd, line, n) == (ssize_t)n;   // one write: bridges may share the file
    long long size = fd >= 0 ? (long long)lseek(fd, 0, SEEK_END) : 0;
    if (fd >= 0) close(fd);
#endif
    if (!ok) fprintf(stderr, "warn: cannot write %s: %s\n", g_cmdlog, strerror(errno));
    if (size > CMDLOG_MAX_BYTES) {
        char old[sizeof g_cmdlog + 2];
        snprintf(old, sizeof old, "%s.1", g_cmdlog);
        (void)remove(old);   // Windows rename() does not replace
        (void)rename(g_cmdlog, old);
    }
}

// `msg` is where the todoId is read from; `what` is escaped onto one line, so
// it can neither forge a log line nor drive the terminal. Device tokens (dst_…, in
// front of every agent command) keep only their first 6 digits.
static void cmdlog(const char *kind, const char *msg, size_t msg_len, const char *what, size_t n) {
    if (!g_cmdlog_on) return;
    const char *todo = NULL; size_t tl = 0;
    if (!json_get_str(msg, msg_len, "todoId", &todo, &tl) || !is_valid_id(todo, tl)) { todo = "-"; tl = 1; }
    char *line = malloc(n * 4 + 160);
    if (!line) { fprintf(stderr, "warn: command not logged: out of memory\n"); return; }
    time_t now = time(NULL);
    size_t u = strftime(line, 32, "%Y-%m-%d %H:%M:%S", localtime(&now));
    u += (size_t)sprintf(line + u, " %s todo=%.*s ", kind, (int)tl, todo);
    size_t body = u;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)what[i];
        if (c == '\n')                 { line[u++] = '\\'; line[u++] = 'n'; }
        else if (c == '\\')            { line[u++] = '\\'; line[u++] = '\\'; }
        else if (c < 32 || c == 127)   u += (size_t)sprintf(line + u, "\\x%02x", c);
        else                           line[u++] = (char)c;
        if (c == '_' && i >= 3 && memcmp(what + i - 3, "dst", 3) == 0) {
            size_t hex = 0;
            while (i + 1 + hex < n && isxdigit((unsigned char)what[i + 1 + hex])) hex++;
            if (hex >= 32) { memcpy(line + u, what + i + 1, 6); memcpy(line + u + 6, "***", 3); u += 9; i += hex; }
        }
    }
    size_t cut = u - body > 200 ? body + 200 : u;
    while (cut < u && ((unsigned char)line[cut] & 0xC0) == 0x80) cut--;   // whole UTF-8 characters
    fprintf(stderr, "▶ %.*s%s\n", (int)cut, line, cut < u ? " …" : "");
    line[u++] = '\n';
    if (g_cmdlog[0]) cmdlog_write(line, u);
    free(line);
}

static session_t *find_session(edge_t *e, const char *sid, size_t sid_len);
// A frame for a local `run` client (shell_relay.h): the reply to the frame it just sent, or anything about its session.
static uint32_t local_route(edge_t *e, const char *s, size_t n) {
    if (e->local_now) return e->local_now;
    const char *sid = NULL; size_t sl = 0;
    if (!e->local_open || !json_get_str(s, n, "sessionId", &sid, &sl)) return 0;
    session_t *ss = find_session(e, sid, sl);
    return ss ? ss->local : 0;
}

static int send_json(edge_t *e, const char *s, size_t n) {
    uint32_t local = local_route(e, s, n);
    if (local) return shell_relay_local_send(&e->shell, local, s, n);
    if (e->ws.closed || !e->noise.handshake_done) return -1;
    debug_wire("→ send", (long)n, s);
    return noise_ws_send(&e->noise, &e->ws, (const uint8_t *)s, n);
}

// adb_relay.h glue: frames go out on the Noise channel; the loopback
// `GET /adb` hook (identity_server.c) asks for a relay listener.
static int adb_send_cb(void *ctx, const char *json, size_t len) { return send_json((edge_t *)ctx, json, len); }

// Both fields come from cdp_local: hex id, base64url token. Never wire-log a bearer.
static int cdpl_check_cb(void *ctx, const char *id, const char *token) {
    edge_t *e = ctx;
    char msg[192];
    int n = token
        ? snprintf(msg, sizeof msg, "{\"type\":\"cdp_local_check\",\"requestId\":\"%s\",\"token\":\"%s\"}", id, token)
        : snprintf(msg, sizeof msg, "{\"type\":\"cdp_local_end\",\"requestId\":\"%s\"}", id);
    if (e->ws.closed || !e->auth_confirmed || n < 0 || (size_t)n >= sizeof msg) return -1;
    int rc = noise_ws_send(&e->noise, &e->ws, (const uint8_t *)msg, (size_t)n);
    noise_wipe(msg, sizeof msg);
    if (rc != 0) fail(e, "local CDP control send failed");
    return rc;
}

// cdp_local `grant`: the extension on this machine asks for a loopback file
// token itself (DOM.setFileInputFiles on the local path). Same mint and device
// policy as the backend's `file_grant` call; the extension already proved the
// backend-issued secret, so it is the backend's own browser.
static uint16_t g_cdpl_port;
static int cdpl_grant_cb(const char *path, char *out, size_t cap, char *err, size_t err_cap) {
    char *expanded = bridge_expand_tilde(path);
    char token[FILE_GRANT_TOKEN_LEN + 1];
    long long size = 0;
    int rc = bridge_file_grant(expanded ? expanded : path, token, sizeof token, &size, err, err_cap);
    const char *mime = bridge_file_mime(expanded ? expanded : path);
    free(expanded);
    if (rc != 0) return -1;
    int n = snprintf(out, cap, "{\"token\":\"%s\",\"port\":%u,\"totalSize\":%lld,\"type\":\"%s\"}",
                     token, (unsigned)g_cdpl_port, size, mime);
    return n > 0 && (size_t)n < cap ? 0 : -1;
}
// Hold adb input while ≥1 MB is queued: the loop drains on POLLOUT and resumes.
static int adb_busy_cb(void *ctx) { return ((edge_t *)ctx)->ws.tx_len >= (1u << 20); }
static uint16_t adb_hook_cb(void *ctx, const char *phone, const char *pspec, char *err, size_t err_cap) {
    edge_t *e = ctx;
    if (!e->noise.handshake_done || !e->identity_sent) { snprintf(err, err_cap, "bridge is not connected to the backend"); return 0; }
    return adb_relay_listener(&e->adb, phone, pspec, err, err_cap);
}

static int shell_ready_cb(void *ctx) { edge_t *e = ctx; return e->noise.handshake_done && e->identity_sent && !e->ws.closed; }
static const char *adb_last_error_cb(void *ctx, const char *phone, const char *pspec) { return adb_relay_last_error(&((edge_t *)ctx)->adb, phone, pspec); }
static uint16_t adb_forget_cb(void *ctx, const char *phone, const char *pspec) { return adb_relay_forget(&((edge_t *)ctx)->adb, phone, pspec); }

static int jfield_str(char *buf, size_t cap, size_t *u, const char *key, const char *val, long len, int comma) {
    if (comma && json_emit_raw(buf, cap, u, ",", 1) < 0) return -1;
    return json_emit_str(buf, cap, u, key, -1) < 0 || json_emit_raw(buf, cap, u, ":", 1) < 0 || json_emit_str(buf, cap, u, val, len) < 0 ? -1 : 0;
}

static int jfield_raw(char *buf, size_t cap, size_t *u, const char *key, const char *val, int comma) {
    if (comma && json_emit_raw(buf, cap, u, ",", 1) < 0) return -1;
    return json_emit_str(buf, cap, u, key, -1) < 0 || json_emit_raw(buf, cap, u, ":", 1) < 0 || json_emit_raw(buf, cap, u, val, strlen(val)) < 0 ? -1 : 0;
}

static int emit_todo_id(char *buf, size_t cap, size_t *u, const session_t *s) {
    return s->todo_id_len > 0 ? jfield_str(buf, cap, u, "todoId", s->todo_id, (long)s->todo_id_len, 1) : 0;
}

static int send_error(edge_t *e,
                      const char *sid, size_t sid_len,
                      const char *bid, size_t bid_len,
                      const char *code, const char *message) {
    char buf[1024]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "error", -1, 0) < 0 ||
        (sid && jfield_str(buf, sizeof buf, &u, "sessionId", sid, (long)sid_len, 1) < 0) ||
        (bid && jfield_str(buf, sizeof buf, &u, "blockId", bid, (long)bid_len, 1) < 0) ||
        jfield_str(buf, sizeof buf, &u, "code", code, -1, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "message", message, -1, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return -1;
    send_json(e, buf, u);
    fprintf(stderr, "error %s: %s\n", code, message);
    return 0;
}

// Reply to an INPUT/SIGNAL request that failed. Same as send_error but
// also echoes `requestId` so the backend can settle the right pending call.
static int send_req_error(edge_t *e,
                          const char *sid, size_t sid_len,
                          const char *rid, size_t rid_len,
                          const char *code, const char *message) {
    char buf[1024]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "error", -1, 0) < 0 ||
        (sid && jfield_str(buf, sizeof buf, &u, "sessionId", sid, (long)sid_len, 1) < 0) ||
        jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "code", code, -1, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "message", message, -1, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return -1;
    send_json(e, buf, u);
    fprintf(stderr, "error %s: %s\n", code, message);
    return 0;
}

static int send_ack(edge_t *e, const char *rid, size_t rid_len) {
    char buf[128]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "ack", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return -1;
    return send_json(e, buf, u);
}

// Emit a FUNCTION_CALL_RESULT_AGENT frame. `result_obj` is a pre-built JSON
// value (object/array/string/number/bool/null) — inlined verbatim into the
// `result` field. Payload-wrapped to match the agent↔edge function-call
// envelope (the only payload-wrapped frame the bridge produces).
static int send_function_call_result(edge_t *e,
                                     const char *rid, size_t rid_len,
                                     const char *aid, size_t aid_len,
                                     const char *eid, size_t eid_len,
                                     const char *result_obj, size_t result_len) {
    // Envelope ≈ 80 bytes of literal JSON + each ID up to 6× expansion via
    // \uXXXX (control bytes). IDs come unvalidated from agent-controlled
    // payload so be generous.
    size_t cap = result_len + (rid_len + aid_len + eid_len) * 6 + 128;
    char *buf = malloc(cap);
    if (!buf) return -1;
    size_t u = 0;
    int ok =
        json_emit_raw(buf, cap, &u, "{", 1) == 0 &&
        jfield_str(buf, cap, &u, "type", "FUNCTION_CALL_RESULT_AGENT", -1, 0) == 0 &&
        json_emit_raw(buf, cap, &u, ",\"payload\":{", 12) == 0 &&
        jfield_str(buf, cap, &u, "requestId", rid, (long)rid_len, 0) == 0 &&
        (aid_len > 0 ? jfield_str(buf, cap, &u, "agentId", aid, (long)aid_len, 1) : 0) == 0 &&
        (eid_len > 0 ? jfield_str(buf, cap, &u, "edgeId", eid, (long)eid_len, 1) : 0) == 0 &&
        json_emit_raw(buf, cap, &u, ",\"success\":true,\"result\":", 25) == 0 &&
        json_emit_raw(buf, cap, &u, result_obj, result_len) == 0 &&
        json_emit_raw(buf, cap, &u, "}}", 2) == 0;
    if (ok) send_json(e, buf, u);
    free(buf);
    return ok ? 0 : -1;
}

static int send_function_call_error(edge_t *e,
                                    const char *rid, size_t rid_len,
                                    const char *aid, size_t aid_len,
                                    const char *eid, size_t eid_len,
                                    const char *message) {
    char buf[1024]; size_t u = 0;
    int ok =
        json_emit_raw(buf, sizeof buf, &u, "{", 1) == 0 &&
        jfield_str(buf, sizeof buf, &u, "type", "FUNCTION_CALL_RESULT_AGENT", -1, 0) == 0 &&
        json_emit_raw(buf, sizeof buf, &u, ",\"payload\":{", 12) == 0 &&
        jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 0) == 0 &&
        (aid_len > 0 ? jfield_str(buf, sizeof buf, &u, "agentId", aid, (long)aid_len, 1) : 0) == 0 &&
        (eid_len > 0 ? jfield_str(buf, sizeof buf, &u, "edgeId", eid, (long)eid_len, 1) : 0) == 0 &&
        json_emit_raw(buf, sizeof buf, &u, ",\"success\":false,", 17) == 0 &&
        jfield_str(buf, sizeof buf, &u, "error", message, -1, 0) == 0 &&
        json_emit_raw(buf, sizeof buf, &u, "}}", 2) == 0;
    if (ok) send_json(e, buf, u);
    fprintf(stderr, "function_call_error: %s\n", message);
    return ok ? 0 : -1;
}

static void send_exit(edge_t *e, session_t *s, int code) {
    flush_output(e, s);  // queued bytes must not arrive after EXIT
    char buf[384]; size_t u = 0;
    char code_buf[32]; snprintf(code_buf, sizeof code_buf, "%d", code);
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "exit", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "sessionId", s->session_id, -1, 1) < 0 ||
        emit_todo_id(buf, sizeof buf, &u, s) < 0 ||
        (s->run_block_id_len > 0 && jfield_str(buf, sizeof buf, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) < 0) ||
        jfield_raw(buf, sizeof buf, &u, "code", code_buf, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return;
    send_json(e, buf, u);
    fprintf(stderr, "PTY exited: %s code=%d\n", s->session_id, code);
}

// Emit one OUTPUT frame for `len` bytes. blockId is included only while a RUN
// is in flight (echoed from the RUN frame for backend correlation). The base64
// buffer is sized per call: the tail emitted at ob_finish() is up to
// OB_STREAM_LAST bytes, which a fixed BUF_SIZE-scaled buffer could not hold
// (b64_encode would return 0 and the frame would vanish silently).
static void emit_output_frame(edge_t *e, session_t *s,
                              const uint8_t *data, size_t len) {
    if (len == 0) return;
    size_t b64_cap = ((len + 2) / 3) * 4 + 1;
    char *b64 = malloc(b64_cap);
    if (!b64) return;
    size_t bn = b64_encode(data, len, b64, b64_cap);
    if (bn == 0) { free(b64); return; }
    size_t cap = bn + 256;
    char *msg = malloc(cap);
    if (!msg) { free(b64); return; }
    size_t u = 0;
    if (json_emit_raw(msg, cap, &u, "{", 1) == 0 &&
        jfield_str(msg, cap, &u, "type", "output", -1, 0) == 0 &&
        jfield_str(msg, cap, &u, "sessionId", s->session_id, -1, 1) == 0 &&
        emit_todo_id(msg, cap, &u, s) == 0 &&
        (!(s->state == SESS_RUNNING && s->run_block_id_len > 0) || jfield_str(msg, cap, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) == 0) &&
        jfield_str(msg, cap, &u, "data", b64, (long)bn, 1) == 0 &&
        json_emit_raw(msg, cap, &u, "}", 1) == 0) send_json(e, msg, u);
    free(msg);
    free(b64);
}

// Last line of defence before OUTPUT leaves the machine: scrub the device
// session token (`dst_` + 64 hex) if it somehow reached the stream.
//
// The bridge injects that token into every RUN wrapper as an `export`, and a
// terminal that echoes its input (ConPTY/conhost — see draining_begin) put
// the whole wrapper line into OUTPUT, i.e. into backend logs and the agent's
// context. The drain removes the echo at the source; this removes the
// *credential* no matter what the source is (a `set -x` trace, `env`, a
// wedged drain, a future wrapper change). Cheap: one memmem over each batch,
// only while a token exists. In place, same length, so framing is unaffected.
//
// Scope: per batch. A token split across two flushes survives — closing that
// needs a hold-back buffer, which would delay every OUTPUT frame to defend
// against a leak the drain already prevents. Not worth it: this layer exists
// to make the *common* leak shapes (a whole echoed wrapper line, an `env`
// dump) non-credential-bearing, not as the primary control.
static void redact_one(const char *token, uint8_t *data, size_t len) {
    size_t tlen = strlen(token);
    if (tlen == 0 || len < tlen) return;
    uint8_t *p = data, *end = data + len;
    while ((size_t)(end - p) >= tlen) {
        uint8_t *hit = memmem(p, (size_t)(end - p), token, tlen);
        if (!hit) return;
        // Keep the `dst_` prefix so a reader can tell what was removed.
        size_t keep = tlen > 4 ? 4 : 0;
        memset(hit + keep, '*', tlen - keep);
        p = hit + tlen;
    }
}

static void redact_token(edge_t *e, uint8_t *data, size_t len) {
    redact_one(e->subagent_token, data, len);
    if (len < 68 || !e->sessions || !memmem(data, len, "dst_", 4)) return;
    for (int i = 0; i < g_max_sessions; i++)
        if (e->sessions[i].active) redact_one(e->sessions[i].run_token, data, len);
}

// Ship whatever is queued for this session now. No-op when nothing is pending.
// Every terminal frame (STEP_DONE / STEP_AWAITING_INPUT / EXIT) calls this
// first, so the tail can never arrive after the frame that closes the step.
static void flush_output(edge_t *e, session_t *s) {
    if (s->obuf_len == 0) { s->obuf_since_ms = 0; return; }
    size_t n = s->obuf_len;
    s->obuf_len = 0;
    s->obuf_since_ms = 0;
    redact_token(e, s->obuf, n);
    emit_output_frame(e, s, s->obuf, n);
}

// Queue OUTPUT bytes. One PTY read (BUF_SIZE) used to become one WS frame, so a
// verbose command pushed thousands of frames/s into the backend's serial
// per-socket processor → head-of-line blocking. Coalesce into ≤OUT_FLUSH_BYTES
// batches, flushed by size here and by OUT_FLUSH_MS age in service_sessions().
// Keep the last PROMPT_TAIL_CAP emitted bytes so the awaiting-input probe can
// ask whether the command left the cursor on an unanswered question.
static void otail_append(session_t *s, const uint8_t *data, size_t len) {
    if (len >= sizeof s->otail) {
        memcpy(s->otail, data + (len - sizeof s->otail), sizeof s->otail);
        s->otail_len = sizeof s->otail;
        return;
    }
    if (s->otail_len + len > sizeof s->otail) {
        size_t drop = s->otail_len + len - sizeof s->otail;
        memmove(s->otail, s->otail + drop, s->otail_len - drop);
        s->otail_len -= drop;
    }
    memcpy(s->otail + s->otail_len, data, len);
    s->otail_len += len;
}

// ── TASK_EXIT output ──
// The exit frame carries the task's log through the RUN's output policy (see
// bg_policy_output). One Noise frame holds < 64 KiB and JSON escaping grows
// text (6× for control bytes), so the sink keeps the first and last
// BG_EXIT_KEEP bytes; send_task_exit halves them until the frame fits.
#define BG_EXIT_KEEP  (24 * 1024)
#define BG_EXIT_FRAME (60 * 1024)
struct bg_exit_sink {
    uint8_t b[2 * BG_EXIT_KEEP];  // head [0, KEEP), then a rolling tail [KEEP, 2·KEEP)
    size_t  len;                  // contiguous: the tail starts only once the head is full
    size_t  cut;                  // bytes dropped between head and tail
};
static void bg_sink_put(struct bg_exit_sink *k, const uint8_t *d, size_t n) {
    if (k->len < BG_EXIT_KEEP) {
        size_t h = BG_EXIT_KEEP - k->len < n ? BG_EXIT_KEEP - k->len : n;
        memcpy(k->b + k->len, d, h); k->len += h; d += h; n -= h;
    }
    if (n == 0) return;
    uint8_t *tail = k->b + BG_EXIT_KEEP;
    size_t tl = k->len - BG_EXIT_KEEP;
    if (n >= BG_EXIT_KEEP) {
        k->cut += tl + n - BG_EXIT_KEEP;
        memcpy(tail, d + n - BG_EXIT_KEEP, BG_EXIT_KEEP);
        k->len = 2 * BG_EXIT_KEEP;
        return;
    }
    if (tl + n > BG_EXIT_KEEP) {
        size_t drop = tl + n - BG_EXIT_KEEP;
        memmove(tail, tail + drop, tl - drop);
        tl -= drop; k->cut += drop;
    }
    memcpy(tail + tl, d, n);
    k->len = BG_EXIT_KEEP + tl + n;
}

static void send_output_bytes(edge_t *e, session_t *s,
                              const uint8_t *data, size_t len) {
    if (len == 0) return;
    if (s->bg_sink) { bg_sink_put(s->bg_sink, data, len); return; }
    // Single emission bigger than the whole buffer: keep ordering, send as-is.
    // Bypasses obuf, so it needs its own redaction pass (callers own the
    // buffer and expect it scrubbed either way — see redact_token).
    if (len > sizeof s->obuf) {
        flush_output(e, s);
        redact_token(e, (uint8_t *)data, len);
        emit_output_frame(e, s, data, len);
        return;
    }
    if (len > sizeof s->obuf - s->obuf_len) flush_output(e, s);
    memcpy(s->obuf + s->obuf_len, data, len);
    s->obuf_len += len;
    if (s->obuf_since_ms == 0) s->obuf_since_ms = monotonic_ms();
    if (s->obuf_len >= OUT_FLUSH_BYTES) flush_output(e, s);
}

// Portable accessor for the shell's OS pid (the PTY child).
#ifdef _WIN32
#  define SHELL_PID(s) ((long)(s)->pty.pid)
#else
#  define SHELL_PID(s) ((long)(s)->pty.child_pid)
#endif

static void send_run_started(edge_t *e, session_t *s, int created) {
    // cwd is up to 1023 bytes and JSON-escaping can expand control bytes 6x;
    // size for the worst case so a valid path never drops the frame (losing
    // RUN_STARTED would drop the live pid/cwd the UI needs for cancel/stdin).
    char buf[8192]; size_t u = 0;
    char pid_buf[24]; snprintf(pid_buf, sizeof pid_buf, "%ld", SHELL_PID(s));
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "run_started", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "sessionId", s->session_id, -1, 1) < 0 ||
        emit_todo_id(buf, sizeof buf, &u, s) < 0 ||
        jfield_str(buf, sizeof buf, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "shellPid", pid_buf, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "created", created ? "true" : "false", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "cwd", s->cwd, -1, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) {
        fprintf(stderr, "run_started serialization overflow for %s — frame dropped\n", s->session_id);
        return;
    }
    send_json(e, buf, u);
}

// exit_code < 0 ⇒ emit `null`. When the shell died during the step, an EXIT
// frame follows; backend doesn't need a separate `alive` flag on STEP_DONE.
static void send_step_done(edge_t *e, session_t *s, int has_code, int exit_code,
                           int timed_out) {
    flush_output(e, s);  // the step's tail must precede its terminal frame
    char buf[512]; size_t u = 0;
    char rc[24]; snprintf(rc, sizeof rc, has_code ? "%d" : "null", exit_code);
    char pid_buf[24]; snprintf(pid_buf, sizeof pid_buf, "%ld", SHELL_PID(s));
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "step_done", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "sessionId", s->session_id, -1, 1) < 0 ||
        emit_todo_id(buf, sizeof buf, &u, s) < 0 ||
        jfield_str(buf, sizeof buf, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "shellPid", pid_buf, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "exitCode", rc, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "timedOut", timed_out ? "true" : "false", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "truncated", s->ob.truncated ? "true" : "false", 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return;
    send_json(e, buf, u);
}

// STEP_DONE for a `detached` RUN: no session ever existed, so a synthetic
// sessionId ("detached") and shellPid 0. The backend keys on blockId only.
static void send_detached_done(edge_t *e, const char *bid, size_t bid_len) {
    char buf[256]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "step_done", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "sessionId", "detached", -1, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "blockId", bid, (long)bid_len, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "shellPid", "0", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "exitCode", "0", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "timedOut", "false", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "truncated", "false", 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return;
    send_json(e, buf, u);
}

// Bridge → server: step's fg process is blocked in a tty read. RUN stays in
// flight; backend resolves the promise with awaitingInput:true so the agent
// can resume via INPUT on the same sessionId. `passwordPrompt` ⇔ ECHO off.
// `reason`: "probe" (foreground task seen blocked on the TTY), "detach" (user
// asked for it), or "timeout"
// (step deadline hit with no stdin signal available — Windows/ConPTY). The
// latter may just be a long-running command; backend surfaces it as timedOut.
static void send_step_awaiting_input(edge_t *e, session_t *s, int password_prompt, const char *reason) {
    flush_output(e, s);  // the prompt itself is usually the last queued chunk
    char buf[4096]; size_t u = 0;
    char shell_pid_buf[24]; snprintf(shell_pid_buf, sizeof shell_pid_buf, "%ld", SHELL_PID(s));
    // Raw process tree under the shell (ps --forest style). Park-time only;
    // the only clue left when the command redirected its prompt away.
    char waiter[2048]; size_t wl = bridge_pty_stdin_waiter(&s->pty, waiter, sizeof waiter);
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "step_awaiting_input", -1, 0) < 0 ||
        jfield_str(buf, sizeof buf, &u, "sessionId", s->session_id, -1, 1) < 0 ||
        emit_todo_id(buf, sizeof buf, &u, s) < 0 ||
        jfield_str(buf, sizeof buf, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "shellPid", shell_pid_buf, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "passwordPrompt", password_prompt ? "true" : "false", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "reason", reason, -1, 1) < 0 ||
        (wl > 0 && jfield_str(buf, sizeof buf, &u, "stdinWaiter", waiter, (long)wl, 1) < 0) ||
        jfield_raw(buf, sizeof buf, &u, "truncated", s->ob.truncated ? "true" : "false", 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return;
    send_json(e, buf, u);
}

static void ob_append(edge_t *e, session_t *s, const uint8_t *d, size_t n);
static void bg_pre_free(session_t *s);
static size_t sentinel_holdback(const session_t *s);
static void ob_finish(edge_t *e, session_t *s);
static void ob_reset(out_policy_t *ob);
static void ob_feed(edge_t *e, session_t *s, const uint8_t *d, size_t n);
static void ob_close(edge_t *e, session_t *s);

// ── RUN staging ─────────────────────────────────────────────────────────────
// A RUN never types its command into the PTY. The command goes to
// `<base>.cmd`, the wrapper (sentinels, env, `( . '<base>.cmd' )`) to
// `<base>.sh`, and the shell gets one ~60-byte line: `. '<base>.sh'`.
//
// Why: typed input is read a byte at a time — bash took 3.4 s for a 700 KB
// command (which froze the single-threaded bridge), MSYS bash pays ~0.32 ms
// per byte, and the tty rewrites bytes (^C, ^D, CRLF) unless they are
// escaped. From a file: every byte arrives as sent, the bridge's write is
// ~60 bytes, a 50-byte step costs ~1 ms (Linux bash) instead of ~8 ms.
// The command is a separate file sourced in a subshell, not pasted into the
// wrapper: one huge `( … )` compound is parsed as a whole, superlinearly (MSYS
// bash ≥90 s, zsh minutes at 200-700 KB), whereas `.` parses command by command.
// A syntax error or a missing file fails only that subshell, so the wrapper
// still reports the exit code.
//
// Files live in a per-user 0700 dir (run_dir). bash keeps a sourced file open
// and re-reads it while executing, so the bridge deletes both when the step
// ends; on Windows that fails while a timed-out step still runs, leaving them
// until the next step on that session or process exit. They hold the same
// device token the shell gets in its env and credentials.json already stores.

// POSIX: /tmp/todoforai-<uid> — on Linux usually tmpfs (RAM), and writable
// under the Landlock jail. Checked on every call (cheap: mkdir+lstat) because
// tmp cleaners may remove it; refuses a dir someone else owns or planted.
// Windows: <per-user temp>/todoforai-run, ASCII only — the path is typed into a
// UTF-8 ConPTY but created through the ANSI API, which disagree outside ASCII
// (a quote would break the quoting). Returns 0 and fills `out`, else -1.
static int run_dir(char *out, size_t cap) {
#ifdef _WIN32
    char dir[MAX_PATH];
    DWORD dn = GetTempPathA((DWORD)sizeof dir, dir);
    if (dn == 0 || dn >= sizeof dir) return -1;
    for (DWORD i = 0; i < dn; i++) {
        if ((unsigned char)dir[i] >= 0x80 || dir[i] == '\'') return -1;
        if (dir[i] == '\\') dir[i] = '/';   // MSYS takes either; '\' is an escape to bash
    }
    int n = snprintf(out, cap, "%stodoforai-run", dir);   // not "todoforai": the default cwd
    if (n <= 0 || (size_t)n >= cap) return -1;
    if (!CreateDirectoryA(out, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return -1;
    return 0;
#else
    int n = snprintf(out, cap, "/tmp/todoforai-%lu", (unsigned long)getuid());
    if (n <= 0 || (size_t)n >= cap) return -1;
    if (mkdir(out, 0700) != 0 && errno != EEXIST) return -1;
    struct stat st;
    if (lstat(out, &st) != 0) return -1;
    if (!S_ISDIR(st.st_mode) || st.st_uid != getuid()) { errno = EACCES; return -1; }
    if ((st.st_mode & 0777) != 0700 && chmod(out, 0700) != 0) return -1;
    return 0;
#endif
}

// Create `path` (must not exist: never adopt a planted file) holding `data`.
static int write_new_file(const char *path, const char *data, size_t len) {
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                           FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD w = 0;
    BOOL ok = WriteFile(h, data, (DWORD)len, &w, NULL) && w == (DWORD)len;
    CloseHandle(h);
    if (!ok) { (void)remove(path); return -1; }
    return 0;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, data + off, len - off);
        if (w < 0 && errno == EINTR) continue;
        if (w == 0) errno = EIO;
        if (w <= 0) break;
        off += (size_t)w;
    }
    int err = off == len ? 0 : errno;
    if (close(fd) != 0 || off != len) {
        if (!err) err = errno;
        (void)unlink(path);
        errno = err;
        return -1;
    }
    return 0;
#endif
}

// Startup: drop staged files a killed bridge left behind. Only ones older
// than a day — another bridge of this user may be running a step right now.
static void sweep_run_dir(void) {
#ifndef _WIN32
    char dir[RUN_PATH_CAP];
    if (run_dir(dir, sizeof dir) != 0) return;
    DIR *d = opendir(dir);
    if (!d) return;
    time_t cutoff = time(NULL) - 24 * 3600;
    struct dirent *de;
    while ((de = readdir(d))) {
        if (strncmp(de->d_name, "tfa-run-", 8) != 0) continue;
        struct stat st;
        if (fstatat(dirfd(d), de->d_name, &st, AT_SYMLINK_NOFOLLOW) == 0 && st.st_mtime < cutoff)
            (void)unlinkat(dirfd(d), de->d_name, 0);
    }
    closedir(d);
#endif
}

static void unstage_wrapper_file(session_t *s) {
    if (!s->wrapper_path[0]) return;
    char f[RUN_PATH_CAP + 8];
    snprintf(f, sizeof f, "%s.cmd", s->wrapper_path); (void)remove(f);
    snprintf(f, sizeof f, "%s.sh",  s->wrapper_path); (void)remove(f);
    s->wrapper_path[0] = '\0';
}

#ifndef _WIN32
// Emergency delivery when staging runs out of space. Never paste raw input:
// tty controls can interrupt the shell, and a bad quote must not swallow the
// wrapper's completion marker. Keep each physical line below MAX_CANON.
static int staging_full(int err) { return err == ENOSPC || err == EDQUOT; }
#define RECOVERY_CMD_MAX 4096
static char *recovery_line(const char *src, size_t len) {
    if (len > 32768) return NULL;
    char *line = malloc(len * 6 + 64);
    if (!line) return NULL;
    char *p = line;
    p += sprintf(p, "eval \"$(command printf '%%b' '");
    for (size_t i = 0; i < len; i++) {
        if (i && i % 44 == 0) p += sprintf(p, "'\\\n'");
        p += sprintf(p, "\\0%03o", (unsigned char)src[i]);
    }
    strcpy(p, "')\"\n");
    return line;
}
#endif

// Step 1: write the command to `<base>.cmd` (new random base) and put the
// wrapper body that runs it, `. '<base>.cmd'`, into `body`. Returns its
// length, or -1 with nothing staged.
static int stage_run_cmd(session_t *s, const char *cmd, size_t cmd_len,
                         char *body, size_t body_cap) {
    unstage_wrapper_file(s);
    char dir[RUN_PATH_CAP - 32];
    if (run_dir(dir, sizeof dir) != 0) return -1;
    uint8_t rnd[8];
    noise_random(rnd, sizeof rnd);
    char hex[17];
    hex_encode(hex, rnd, sizeof rnd);
    snprintf(s->wrapper_path, sizeof s->wrapper_path, "%s/tfa-run-%s", dir, hex);
    char f[RUN_PATH_CAP + 8];
    snprintf(f, sizeof f, "%s.cmd", s->wrapper_path);
    int n = snprintf(body, body_cap, ". '%s'", f);
    if (n <= 0 || (size_t)n >= body_cap || write_new_file(f, cmd, cmd_len) != 0) {
        s->wrapper_path[0] = '\0';
        return -1;
    }
    return n;
}

// Step 2: write the wrapper to `<base>.sh` and put the line that sources it,
// `. '<base>.sh'\n`, into `line`. Returns its length, or -1 (caller owns cleanup).
static int stage_run_wrapper(session_t *s, const char *wrapped, size_t wn,
                             char *line, size_t line_cap) {
    char f[RUN_PATH_CAP + 8];
    snprintf(f, sizeof f, "%s.sh", s->wrapper_path);
    int n = snprintf(line, line_cap, ". '%s'\n", f);
    if (n <= 0 || (size_t)n >= line_cap) { errno = ENAMETOOLONG; return -1; }
    if (write_new_file(f, wrapped, wn) != 0) return -1;
    return n;
}

// Park a running step: hand the RUN back to the backend (STEP_AWAITING_INPUT)
// while the shell keeps running. Used by the stdin-blocked probe and by an
// explicit `detach` frame from the user. The deadline is dropped so the
// timeout no longer fires; the agent drives the step by pid until STEP_DONE,
// after which normal (one-shot or persistent) teardown rules apply.
static ssize_t find_sentinel(const session_t *s);
static void park_flush(edge_t *e, session_t *s) {
    // Flush held-back output, but keep any trailing sentinel prefix: the
    // command may be completing right now and a sentinel prefix could already
    // sit in tail_buf (see forward_pty_output). Emitting it would make the
    // sentinel unmatchable and leave the session RUNNING forever.
    // Same for a whole result candidate whose code/terminator is still in
    // flight ("<sentinel>:13"): flushing it would lose the step's end.
    size_t keep = sentinel_holdback(s);
    ssize_t cand = find_sentinel(s);
    if (cand >= 0) keep = s->tail_len - (size_t)cand;
    if (s->tail_len > keep) {
        size_t emit = s->tail_len - keep;
        ob_append(e, s, s->tail_buf, emit);
        memmove(s->tail_buf, s->tail_buf + emit, keep);
        s->tail_len = keep;
    }
    ob_finish(e, s);
}

static void bg_set_awaiting(session_t *s, int awaiting) {
    s->bg_awaiting = awaiting;
    s->bg_await_mark_ms = s->last_active_ms;
}

static int bg_handoff(edge_t *e, session_t *s, const char *reason, int password_prompt);

static void park_step(edge_t *e, session_t *s, int password_prompt, const char *reason) {
    if (s->parked || s->bg) return;
    // The RUN opted in: a step that would park becomes a background task in
    // place (same PTY, same pid) instead of STEP_AWAITING_INPUT.
    if (s->bg_on_park && bg_handoff(e, s, reason, password_prompt) == 0) return;
    s->parked = 1;
    park_flush(e, s);
    // one_shot is deliberately NOT cleared: the session only needs to outlive
    // the *step* (agent resumes/kills by pid via the backend's pending run);
    // once STEP_DONE settles it the backend forgets the pid, so run_finish
    // tears a one-shot down exactly as it would without the park.
    s->deadline_ms = 0;
    send_step_awaiting_input(e, s, password_prompt, reason);  // reads ob.truncated before reset
    // Post-park output is a fresh delta (mirrors edge resetForInteraction).
    ob_reset(&s->ob);
    fprintf(stderr, "RUN parked (%s): %s\n", reason, s->run_block_id);
}

// BridgeHandler prefixes owner TODO runs with this exact export. Shared runs
// carry an additional actor assignment and are not eligible for local RUN.
// A signed command (grant.h) cannot be prefixed: its token is the frame's "token".
static void owner_run_token(char out[80], const char *cmd, const char *msg, size_t msg_len) {
    static const char prefix[] = "export TODOFORAI_API_TOKEN=dst_";
    const char *t; size_t tl;
    out[0] = 0;
    if (json_get_str(msg, msg_len, "token", &t, &tl)) {
        if (tl != 68 || memcmp(t, "dst_", 4)) return;
        for (size_t i = 4; i < tl; i++) if (!strchr("0123456789abcdef", t[i]) || !t[i]) return;
        memcpy(out, t, 68); out[68] = 0;
        return;
    }
    if (strncmp(cmd, prefix, sizeof prefix - 1)) return;
    const char *hex = cmd + sizeof prefix - 1;
    if (strspn(hex, "0123456789abcdef") != 64 || strncmp(hex + 64, ";\n", 2)) return;
    memcpy(out, hex - 4, 68); out[68] = 0;
}

// Reset per-step state. Trailing PTY bytes still emit OUTPUT (no blockId).
// One-shot sessions tear down here (parked or not); agent-owned sessions
// (RUN carried a sessionId) survive.
static void run_finish(session_t *s) {
    s->run_token[0] = 0;
    if (s->bg) bg_task_close(&s->bgt);   // TASK_EXIT (if any) already sent
    bg_pre_free(s);
    s->bg = 0; s->bg_on_park = 0; s->bg_awaiting = 0; s->bg_killed = 0; s->bg_kill_at_ms = 0;
    s->state = SESS_IDLE;
    s->tail_len = 0;
    s->deadline_ms = 0;
    s->run_block_id_len = 0;
    s->run_block_id[0] = '\0';
    s->sentinel_len = 0;
    s->draining_begin = 0;
    s->pause_consec_ticks = 0;
    s->parked = 0;
    // LRU: command just finished; refresh the activity stamp so this session
    // is the most-recently-used.
    s->last_active_ms = monotonic_ms();
    if (s->one_shot) {
        // SIGKILL (not "exit\n"): the shell must not outlive its one-shot.
        // No EXIT frame: STEP_DONE already settled the promise.
        fprintf(stderr, "PTY auto-close %s (one-shot done)\n", s->session_id);
        bridge_pty_signal(&s->pty, /*SIGKILL=*/9);
        bridge_pty_close(&s->pty);
        s->active = 0;
        s->one_shot = 0;
    }
    // After the shell is gone: while it lives it may still hold the file.
    unstage_wrapper_file(s);
}

// ── Background tasks (bg_task.h) ────────────────────────────────────────────
// Frames (all carry pid = SHELL_PID, the task id, plus the RUN's
// chatMessageId/chatBlockId pair when it had one):
//   STEP_BACKGROUND {blockId, sessionId, pid, reason, outputPath, inputPath,
//                    startedAt, passwordPrompt, truncated}  — settles the RUN
//   TASK_STATE      {pid, awaitingInput[, stdinWaiter]}
//   TASK_EXIT       {pid, exitCode|null, killed, durationMs, startedAt,
//                    outputPath, output}
// TASK_EXIT is lost if the backend is unreachable at that moment; it then
// reconciles with TASK_LIST after reconnect (absent pid ⇒ exited).
#define BG_MAX_TASKS 32
#define BG_KILL_GRACE_MS 3000

static int bg_count(const edge_t *e) {
    int n = 0;
    for (int i = 0; i < g_max_sessions; i++) n += e->sessions[i].active && e->sessions[i].bg;
    return n;
}

static int emit_bg_common(char *buf, size_t cap, size_t *u, const char *type, const session_t *s) {
    char pid_buf[24]; snprintf(pid_buf, sizeof pid_buf, "%ld", SHELL_PID(s));
    char st_buf[24];  snprintf(st_buf, sizeof st_buf, "%lld", (long long)s->bg_started_wall);
    return json_emit_raw(buf, cap, u, "{", 1) < 0 ||
           jfield_str(buf, cap, u, "type", type, -1, 0) < 0 ||
           jfield_str(buf, cap, u, "sessionId", s->session_id, -1, 1) < 0 ||
           emit_todo_id(buf, cap, u, s) < 0 ||
           jfield_raw(buf, cap, u, "pid", pid_buf, 1) < 0 ||
           jfield_raw(buf, cap, u, "startedAt", st_buf, 1) < 0 ||
           (s->bg_chat_blk[0] &&
            (jfield_str(buf, cap, u, "chatMessageId", s->bg_chat_msg, -1, 1) < 0 ||
             jfield_str(buf, cap, u, "chatBlockId", s->bg_chat_blk, -1, 1) < 0)) ? -1 : 0;
}

// Hand the in-flight step off as a background task: settle the RUN with
// STEP_BACKGROUND and keep the PTY. -1 ⇒ not possible (cap, file error); the
// caller falls back to its foreground path.
static int bg_handoff(edge_t *e, session_t *s, const char *reason, int password_prompt) {
    if (bg_count(e) >= BG_MAX_TASKS) {
        fprintf(stderr, "background: %d tasks running — %s stays foreground\n", BG_MAX_TASKS, s->session_id);
        return -1;
    }
    if (bg_task_open(&s->bgt, SHELL_PID(s)) != 0) {
        fprintf(stderr, "background: cannot create task files for pid %ld: %s\n", SHELL_PID(s), strerror(errno));
        return -1;
    }
    // Still draining the begin marker (handoff right after delivery): those
    // bytes are wrapper echo, never output — leave them to the drain.
    if (!s->draining_begin) park_flush(e, s);
    flush_output(e, s);
    // The file starts with what the step already printed (same token scrub).
    if (s->bg_pre_dropped) {
        static const char note[] = "[bridge: earlier output discarded]\n";
        bg_task_write(&s->bgt, note, sizeof note - 1);
    }
    for (size_t off = 0; off < s->bg_pre_len; ) {
        uint8_t cp[BUF_SIZE];
        size_t k = s->bg_pre_len - off < sizeof cp ? s->bg_pre_len - off : sizeof cp;
        memcpy(cp, s->bg_pre + off, k);
        redact_token(e, cp, k);
        bg_task_write(&s->bgt, cp, k);
        off += k;
    }
    // Everything up to here already streamed as STEP_OUTPUT before handoff;
    // TASK_EXIT sends only what arrives from this offset on.
    s->bgt.sent_off = s->bgt.out_len;
    bg_pre_free(s);
    int awaiting = password_prompt || !strcmp(reason, "probe");
    char buf[4096]; size_t u = 0;
    if (emit_bg_common(buf, sizeof buf, &u, "step_background", s) < 0 ||
        jfield_str(buf, sizeof buf, &u, "blockId", s->run_block_id, (long)s->run_block_id_len, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "reason", reason, -1, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "outputPath", s->bgt.out_path, -1, 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "inputPath", s->bgt.in_path, -1, 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "awaitingInput", awaiting ? "true" : "false", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "passwordPrompt", password_prompt ? "true" : "false", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "truncated", s->ob.truncated ? "true" : "false", 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) {
        bg_task_close(&s->bgt);
        return -1;
    }
    send_json(e, buf, u);
    s->bg = 1;
    s->parked = 0;
    s->deadline_ms = 0;          // a task lives until it exits or TASK_KILL
    bg_set_awaiting(s, awaiting);
    s->bg_in_poll_ms = 0;
    ob_reset(&s->ob);
    // The step's routing is over: late frames must not carry its blockId.
    s->run_block_id_len = 0; s->run_block_id[0] = '\0';
    fprintf(stderr, "RUN → background task pid %ld (%s): %s\n", SHELL_PID(s), reason, s->bgt.out_path);
    return 0;
}

static void send_task_state(edge_t *e, session_t *s, int awaiting) {
    // Sized for the worst-case escape of the waiter (6 bytes per control
    // char) plus the ids: an overflow would drop the frame, and marking the
    // state as reported would then suppress the retry on the next tick.
    char buf[16384]; size_t u = 0;
    char waiter[2048]; size_t wl = awaiting ? bridge_pty_stdin_waiter(&s->pty, waiter, sizeof waiter) : 0;
    if (emit_bg_common(buf, sizeof buf, &u, "task_state", s) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "awaitingInput", awaiting ? "true" : "false", 1) < 0 ||
        (wl > 0 && jfield_str(buf, sizeof buf, &u, "stdinWaiter", waiter, (long)wl, 1) < 0) ||
        json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) return;
    send_json(e, buf, u);
    bg_set_awaiting(s, awaiting);
}

// Trim an incomplete trailing UTF-8 sequence at b[0..n) (possible when a cut
// landed mid-character — at h == BG_EXIT_KEEP, b[h] belongs to the tail, so we
// cannot look forward past h).
static size_t utf8_trim_end(const uint8_t *b, size_t n) {
    if (n == 0 || (b[n - 1] & 0x80) == 0) return n;
    size_t i = n;
    while (i > 0 && n - i < 4 && (b[i - 1] & 0xC0) == 0x80) i--;
    if (i == 0) return 0;
    uint8_t lead = b[i - 1];
    if (lead < 0x80) return i;
    size_t need = (lead & 0xE0) == 0xC0 ? 2 : (lead & 0xF0) == 0xE0 ? 3 : (lead & 0xF8) == 0xF0 ? 4 : 0;
    return (need && n - (i - 1) == need) ? n : i - 1;
}

// The task's unread log (sent_off..out_len) through the RUN's own output policy
// (s->ob kept the resolved mode since the handoff): a woken agent gets only the
// continuation after what already streamed, not a replay or a fixed tail.
static void bg_policy_output(edge_t *e, session_t *s, struct bg_exit_sink *k) {
    if (!s->bgt.open || s->bgt.sent_off >= s->bgt.out_len) return;
    ob_reset(&s->ob);
    s->bg_sink = k;
    uint8_t buf[BUF_SIZE]; size_t n;
    long long off = s->bgt.sent_off;
    while ((n = bg_task_read(&s->bgt, off, buf, sizeof buf)) > 0) {
        ob_feed(e, s, buf, n);
        off += (long long)n;
    }
    ob_close(e, s);
    s->bg_sink = NULL;
    s->bgt.sent_off = off;
}

// TASK_EXIT; the caller then run_finish()es (closes files, frees one-shots).
static void send_task_exit(edge_t *e, session_t *s, int has_code, int code) {
    struct bg_exit_sink *k = calloc(1, sizeof *k);
    char *buf = malloc(BG_EXIT_FRAME);
    char *out = malloc(sizeof k->b + 1024);
    if (!k || !buf || !out) goto done;
    bg_policy_output(e, s, k);
    char rc[24]; snprintf(rc, sizeof rc, has_code ? "%d" : "null", code);
    char dur[24]; snprintf(dur, sizeof dur, "%lld", (long long)(monotonic_ms() - s->bg_started_mono));
    // Keep the first h and last t bytes; halve both until the frame fits.
    size_t L = k->len, gap = k->cut ? BG_EXIT_KEEP : L, h = gap, t = L - gap, u;
    for (;;) {
        if (k->cut || h < L) h = utf8_trim_end(k->b, h);            // whole UTF-8 chars only
        while (t > 0 && (k->b[L - t] & 0xC0) == 0x80) t--;
        size_t dropped = k->cut + (L - h - t), ol = h;
        memcpy(out, k->b, h);
        if (dropped) {
            int m = snprintf(out + ol, 1024, "\n\n... [%zu chars cut to fit the exit frame; whole log: %s] ...\n\n",
                             dropped, s->bgt.out_path);
            if (m > 0 && m < 1024) ol += (size_t)m;
        }
        memcpy(out + ol, k->b + L - t, t); ol += t;
        // The log was scrubbed per write; a token split across two writes is whole again here.
        redact_token(e, (uint8_t *)out, ol);
        u = 0;
        if (emit_bg_common(buf, BG_EXIT_FRAME, &u, "task_exit", s) == 0 &&
            jfield_raw(buf, BG_EXIT_FRAME, &u, "exitCode", rc, 1) == 0 &&
            jfield_raw(buf, BG_EXIT_FRAME, &u, "killed", s->bg_killed ? "true" : "false", 1) == 0 &&
            jfield_raw(buf, BG_EXIT_FRAME, &u, "durationMs", dur, 1) == 0 &&
            jfield_str(buf, BG_EXIT_FRAME, &u, "outputPath", s->bgt.out_path, -1, 1) == 0 &&
            jfield_str(buf, BG_EXIT_FRAME, &u, "output", out, (long)ol, 1) == 0 &&
            json_emit_raw(buf, BG_EXIT_FRAME, &u, "}", 1) == 0) break;
        if (h + t == 0) goto done;
        size_t total = (h + t) / 2;
        h = total / 2; t = total - h;
        if (k->cut && t > L - gap) t = L - gap;
    }
    if (send_json(e, buf, u) != 0)
        fprintf(stderr, "TASK_EXIT pid %ld not delivered (offline) — TASK_LIST reconciles\n", SHELL_PID(s));
    fprintf(stderr, "background task pid %ld exited (%s)\n", SHELL_PID(s), rc);
done:
    free(out); free(buf); free(k);
}

static session_t *find_task(edge_t *e, long pid) {
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (s->active && s->bg && SHELL_PID(s) == pid) return s;
    }
    return NULL;
}

// What a waiting task left on screen: the end of its output (≤ PROMPT_TAIL_CAP),
// whole lines and whole UTF-8 characters, token scrubbed. Travels only in the
// TASK_LIST reply — asked live by the UI, never stored and never shown to the agent.
static size_t bg_prompt_tail(edge_t *e, const session_t *s, uint8_t *out) {
    size_t n = s->otail_len, i = 0;
    memcpy(out, s->otail, n);
    if (n == sizeof s->otail) {                       // full ⇒ the first line may be cut
        const uint8_t *nl = memchr(out, '\n', n);
        if (nl) i = (size_t)(nl - out) + 1;
        while (i < n && (out[i] & 0xC0) == 0x80) i++;
    }
    n = i + utf8_trim_end(out + i, n - i);
    memmove(out, out + i, n - i);
    redact_token(e, out, n - i);
    return n - i;
}

// TASK_LIST: every live task (paths are derivable from pid and were sent in
// STEP_BACKGROUND). Sent after each (re)connect and on request, so the
// backend can close registry rows whose TASK_EXIT it never got.
static void send_task_list(edge_t *e, const char *rid, size_t rid_len) {
    char buf[BUF_SIZE * 8]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "task_list", -1, 0) < 0 ||
        (rid_len && jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 1) < 0) ||
        json_emit_raw(buf, sizeof buf, &u, ",\"tasks\":[", 10) < 0) return;
    int first = 1, left = bg_count(e);
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || !s->bg) continue;
        if ((!first && json_emit_raw(buf, sizeof buf, &u, ",", 1) < 0) ||
            emit_bg_common(buf, sizeof buf, &u, "task", s) < 0 ||
            jfield_raw(buf, sizeof buf, &u, "awaitingInput", s->bg_awaiting ? "true" : "false", 1) < 0) goto overflow;
        left--;
        // The prompt is an extra, on request only (not in the reconnect list),
        // and never at the cost of a later task's entry: absent ⇒ "exited".
        uint8_t prompt[PROMPT_TAIL_CAP];
        size_t pl = rid_len && s->bg_awaiting ? bg_prompt_tail(e, s, prompt) : 0;
        if (pl > 0 && u + 6 * pl + 16 + (size_t)left * 512 < sizeof buf &&
            jfield_str(buf, sizeof buf, &u, "prompt", (const char *)prompt, (long)pl, 1) < 0) goto overflow;
        if (json_emit_raw(buf, sizeof buf, &u, "}", 1) < 0) goto overflow;
        first = 0;
    }
    if (json_emit_raw(buf, sizeof buf, &u, "]}", 2) < 0) goto overflow;
    send_json(e, buf, u);
    return;
overflow:
    // Absent ⇒ "exited" for the receiver, so a partial list would close live
    // tasks. Entries are ~400 B × BG_MAX_TASKS: unreachable, but never lie.
    fprintf(stderr, "task_list overflow — not sent\n");
}

// Search tail_buf for sentinel start (returns offset, or -1 if absent).
static ssize_t find_sentinel(const session_t *s) {
    if (s->tail_len < s->sentinel_len) return -1;
    void *m = memmem(s->tail_buf, s->tail_len, s->sentinel, s->sentinel_len);
    return m ? (ssize_t)((uint8_t *)m - s->tail_buf) : -1;
}

// Bytes at the end of tail_buf that are a proper prefix of the sentinel —
// the only bytes that must be held back (they could complete on the next
// read). Anything else is safe to emit now. Holding a flat (sentinel_len-1)
// instead swallowed short prompts: `[sudo] password for six: ` is 25 bytes,
// so the step parked with "(no output)" and the user never saw the prompt.
static size_t sentinel_holdback(const session_t *s) {
    size_t max = s->sentinel_len > 0 ? s->sentinel_len - 1 : 0;
    if (max > s->tail_len) max = s->tail_len;
    for (size_t k = max; k > 0; k--)
        if (memcmp(s->tail_buf + s->tail_len - k, s->sentinel, k) == 0) return k;
    return 0;
}

// Streaming variant: also hold the "\n"/"\r\n" separator just before that
// prefix (or at the very end). bash's printf writes the wrapper's leading '\n'
// and the sentinel line as two write()s, so a read can end right after the
// separator; emitting it then left a stray trailing "\r\n" in the step output
// that the success path can no longer trim. (park_step flushes it: there it
// is real output.)
static size_t sentinel_holdback_sep(const session_t *s) {
    size_t k = sentinel_holdback(s);
    const uint8_t *end = s->tail_buf + s->tail_len - k;
    size_t avail = s->tail_len - k;
    if (avail >= 1 && end[-1] == '\n') k += (avail >= 2 && end[-2] == '\r') ? 2 : 1;
    else if (k == 0 && avail >= 1 && end[-1] == '\r') k = 1;  // "\r" of a split "\r\n"
    return k;
}

// Append `data[len]` into the tail buffer. By construction (see TAIL_CAP),
// the buffer always has room for one full PTY read plus the held-back tail.
static void tail_append(session_t *s, const uint8_t *data, size_t len) {
    if (len > TAIL_CAP - s->tail_len) len = TAIL_CAP - s->tail_len;
    memcpy(s->tail_buf + s->tail_len, data, len);
    s->tail_len += len;
}

// Per-step begin drain (see draining_begin in session_t): consume tail_buf,
// dropping everything up to and past the begin sentinel's line. Returns 1
// when the drain is over (leftover bytes stay in tail_buf for the caller),
// 0 while still draining (tail_buf holds at most a partial candidate).
//
// The wrapper split-quotes the sentinel ('__BRIDGE_''BEGIN_…'), so the
// ECHOED command never contains the contiguous marker — the first full match
// is guaranteed to be the printf's real output. Only the marker and an
// immediately following line ending are dropped (see below for why the
// newline may never come on ConPTY).
//
// Fail-safe: if the marker still hasn't appeared after BEGIN_DRAIN_MAX drained
// bytes (shell startup failed, non-bash shell mangled the wrapper, …), give up
// and pass output through — bounded prompt noise beats swallowing a RUN.
#define BEGIN_DRAIN_MAX (64 * 1024)
static int begin_drain_scan(session_t *s) {
    void *m = s->tail_len >= s->begin_len
        ? memmem(s->tail_buf, s->tail_len, s->begin_sentinel, s->begin_len)
        : NULL;
    if (!m) {
        // Drop all but a possible marker prefix.
        size_t keep = s->begin_len - 1;
        if (keep > s->tail_len) keep = s->tail_len;
        s->begin_dropped += s->tail_len - keep;  // only what actually goes away
        if (s->begin_dropped > BEGIN_DRAIN_MAX) {
            fprintf(stderr, "begin drain overflow on %s — passing output through\n", s->session_id);
            s->draining_begin = 0;
            return 1;  // keep tail_buf as ordinary output (redact_token still
                       // scrubs the device token from anything we emit)
        }
        memmove(s->tail_buf, s->tail_buf + s->tail_len - keep, keep);
        s->tail_len = keep;
        return 0;
    }
    // Marker found: drop it plus the "\r\n" / "\n" DIRECTLY after it — never
    // scan ahead for a newline. ConPTY renders a screen, not a byte stream:
    // when the command prints nothing, the printf's '\n' comes back as a
    // cursor move (`\e[7;1H`, stripped by vt_strip) and the STEP sentinel
    // follows the marker on the same "line". Scanning to the next '\n' then
    // swallowed the result line → RUN hung until timeout (`true` ~20-40%
    // on Windows, never with output).
    size_t at = (size_t)((uint8_t *)m - s->tail_buf) + s->begin_len;
        size_t start = (size_t)((uint8_t *)m - s->tail_buf);
    if (at < s->tail_len && s->tail_buf[at] == '\r') at++;
    if (at >= s->tail_len) {
        // Line ending may still be in flight — hold from the marker start.
        memmove(s->tail_buf, s->tail_buf + start, s->tail_len - start);
        s->tail_len -= start;
        return 0;
    }
    if (s->tail_buf[at] == '\n') at++;
    memmove(s->tail_buf, s->tail_buf + at, s->tail_len - at);
    s->tail_len -= at;
    s->draining_begin = 0;
    return 1;
}

// ── Output policy engine (RUN path) ─────────────────────────────────────────
// Streams the head live (line-capped), goes silent once the head fills, rolls
// the last `last_limit` bytes in a tail, and emits a truncation notice + tail
// at the end. Mirrors edge's OutputBuffer (edge/bun/src/shell.ts) so both
// transports cut identically. The backend just concatenates OUTPUT bytes.

// Feed one byte; returns what a terminal would do with it. CR_ESC = part of an
// escape sequence that neither moves the cursor nor erases (colors etc.):
// pass through, count nothing.
static cr_act_t cr_feed(cr_tok_t *t, uint8_t c) {
    switch (t->st) {
    case 0:
        if (c == 0x1b) { t->st = 1; return CR_ESC; }
        if (c == '\n') return CR_NL;
        if (c == '\r') return CR_CR;
        return CR_TEXT;
    case 1:
        if (c == '[') { t->st = 2; t->csi_len = 0; }
        else if (c == ']') t->st = 3;
        else t->st = 0;  // 2-byte ESC sequence (charset selects take one more byte we count as text; harmless)
        return CR_ESC;
    case 2:
        if (c >= 0x40 && c <= 0x7e) {
            t->st = 0;
            int plain = t->csi_len == 0;
            int one = t->csi_len == 1 && t->csi[0] == '1';
            int zero = t->csi_len == 1 && t->csi[0] == '0';
            if (c == 'G' && (plain || one)) return CR_CR;     // cursor to column 1
            if (c == 'K' && (plain || zero)) return CR_ERASE; // erase to end of line
            return CR_ESC;
        }
        if (t->csi_len < sizeof t->csi) t->csi[t->csi_len++] = c;
        return CR_ESC;
    case 3:
        if (c == 0x07) t->st = 0;
        else if (c == 0x1b) t->st = 4;
        return CR_ESC;
    default:
        t->st = (c == '\\') ? 0 : 3;
        return CR_ESC;
    }
}

// Resolve the RUN's `output` mode to concrete limits. Mirrors
// resolveOutputPolicy(): unknown/absent ⇒ "safe".
static void ob_resolve(out_policy_t *ob, const char *mode, size_t mode_len) {
    size_t first, last, cap, line;
#define OB_MODE_IS(str) (mode && mode_len == sizeof(str) - 1 && memcmp(mode, str, sizeof(str) - 1) == 0)
    if (OB_MODE_IS("wide")) {
        first = OB_STREAM_FIRST; last = OB_STREAM_LAST; cap = OB_STREAM_FIRST + OB_STREAM_LAST; line = OB_NOLIMIT;
    } else if (OB_MODE_IS("full")) {
        first = OB_NOLIMIT; last = 0; cap = OB_RUN_CAP; line = OB_NOLIMIT;
    } else if (OB_MODE_IS("raw")) {
        first = OB_NOLIMIT; last = 0; cap = OB_NOLIMIT; line = OB_NOLIMIT;
    } else { // safe (default)
        first = OB_STREAM_FIRST; last = OB_STREAM_LAST; cap = OB_STREAM_FIRST + OB_STREAM_LAST; line = OB_LINE_LEN;
    }
#undef OB_MODE_IS
    // head_limit = min(first, cap); last_limit = min(last, cap - head_limit).
    size_t head = (cap == OB_NOLIMIT) ? first
                : (first == OB_NOLIMIT) ? cap
                : (first < cap ? first : cap);
    size_t lastlim;
    if (cap == OB_NOLIMIT) lastlim = last;
    else { size_t room = (head >= cap) ? 0 : cap - head; lastlim = last < room ? last : room; }
    ob->head_limit = head; ob->last_limit = lastlim; ob->line_limit = line;
    ob->tail_lines = 0;
    ob_reset(ob);
}

// ── Trailing `| tail -N` strip ──────────────────────────────────────────────
// `cmd | tail -N` is how a model keeps a noisy command's result small — but
// tail prints nothing until its stdin closes, so a step that hits its
// deadline parks with "(no output)" and the agent never learns how far the
// command got (qemu boot + `apk add` sat 7 minutes behind `| tail -60`).
// When the step is ONE pipeline ending in `| tail -N`, the bridge drops the
// tail stage, runs the prefix, and applies the last-N-lines cut itself from
// the rolling output tail: at a park the agent sees the last N lines so far,
// at step end exactly what tail would have printed, and the exit code is the
// real command's (tail's was always 0). Fails open: anything the scanner
// can't prove a single pipeline (`;`, `&&`, `||`, `&`, `|&`, newline,
// backtick, comment at top level, unbalanced parens/quotes) runs untouched,
// as do `tail -f`, `tail +N`, `tail -c`, files, and the raw/full output
// modes (their contract is "bytes as-is"). Known, accepted differences:
// stderr shares the N-line budget (a real `| tail` lets it scroll past), and
// the command writes to a tty instead of a pipe (isatty-aware formatting).
static int cmd_is_single_pipeline(const char *c, size_t n) {
    int sq = 0, dq = 0, depth = 0;
    for (size_t i = 0; i < n; i++) {
        char ch = c[i];
        if (sq) { if (ch == '\'') sq = 0; continue; }
        if (ch == '\\') { i++; continue; }
        if (dq) { if (ch == '"') dq = 0; continue; }
        switch (ch) {
        case '\'': sq = 1; break;
        case '"':  dq = 1; break;
        case '`':  return 0;
        case '(': depth++; break;                 // `{`/`}` can be literal args; `;` inside a brace group fails open
        case ')': if (--depth < 0) return 0; break;
        case '#':  if (i == 0 || c[i - 1] == ' ' || c[i - 1] == '\t') return 0; break;
        case '\n': case ';': if (depth == 0) return 0; break;
        case '|':  if (depth == 0 && i + 1 < n && c[i + 1] == '|') return 0; break;
        case '&':
            if (depth) break;
            // Redirections (`2>&1`, `<&0`, `&>f`) and `|&` are not separators.
            if (i > 0 && (c[i - 1] == '>' || c[i - 1] == '<' || c[i - 1] == '|')) break;
            if (i + 1 < n && c[i + 1] == '>') break;
            return 0;
        default: break;
        }
    }
    return !sq && !dq && depth == 0;
}

static int ob_blank(char ch) { return ch == ' ' || ch == '\t'; }
static int ends_with_lit(const char *c, size_t n, const char *lit, size_t lit_len) {
    return n >= lit_len && memcmp(c + n - lit_len, lit, lit_len) == 0;
}

// cmd ends in `| tail -N` / `-n N` / `-nN` / `--lines[= ]N` and the
// rest is one pipeline ⇒ returns N and sets *prefix_len to the pipeline
// without the tail stage. Returns 0 (nothing to strip) otherwise.
static long strip_trailing_tail(const char *c, size_t n, size_t *prefix_len) {
    size_t e = n;
    while (e > 0 && isspace((unsigned char)c[e - 1])) e--;
    size_t d = e;
    while (d > 0 && c[d - 1] >= '0' && c[d - 1] <= '9') d--;
    if (d == e || e - d > 6) return 0;
    long lines = 0;
    for (size_t i = d; i < e; i++) lines = lines * 10 + (c[i] - '0');
    if (lines <= 0) return 0;
    size_t q = d; int spaced = 0;
    while (q > 0 && ob_blank(c[q - 1])) { q--; spaced = 1; }
    size_t p;
    if (!spaced && ends_with_lit(c, q, "--lines=", 8)) p = q - 8;
    else if (spaced && ends_with_lit(c, q, "--lines", 7)) p = q - 7;
    else if (ends_with_lit(c, q, "-n", 2)) p = q - 2;
    else if (!spaced && q > 0 && c[q - 1] == '-') p = q - 1;
    else return 0;
    if (p == 0 || !ob_blank(c[p - 1])) return 0;
    while (p > 0 && ob_blank(c[p - 1])) p--;
    if (!ends_with_lit(c, p, "tail", 4)) return 0;
    p -= 4;
    if (p > 0 && !ob_blank(c[p - 1]) && c[p - 1] != '|') return 0;
    while (p > 0 && ob_blank(c[p - 1])) p--;
    if (p == 0 || c[p - 1] != '|') return 0;
    p--;
    if (p > 0 && (c[p - 1] == '|' || c[p - 1] == '\\')) return 0;  // `||`, `\|`
    while (p > 0 && ob_blank(c[p - 1])) p--;
    if (p == 0 || !cmd_is_single_pipeline(c, p)) return 0;
    *prefix_len = p;
    return lines;
}

// Switch the step's policy to tail-mode: no live head (the backend would
// concatenate it into the result), everything rolls through the tail.
static void ob_set_tail_lines(out_policy_t *ob, long lines) {
    ob->tail_lines = lines;
    ob->head_limit = 0;
    ob->last_limit = OB_STREAM_LAST;
}
// Only the capped modes (safe/wide) get the strip: raw/full promise the
// command's bytes untouched, and their head would not fit the tail buffer.
static int ob_tail_strip_ok(const out_policy_t *ob) {
    return ob->head_limit != OB_NOLIMIT && ob->head_limit <= OB_STREAM_FIRST;
}

// Clear counters/tail but keep the resolved limits (used at STEP_AWAITING_INPUT,
// mirroring edge's resetForInteraction so post-prompt output is a fresh delta).
static void ob_reset(out_policy_t *ob) {
    ob->head_len = 0; ob->head_raw = 0; ob->total_len = 0; ob->truncated = 0; ob->notice_sent = 0;
    ob->col = 0; ob->line_len = 0; ob->line_charged = 0; ob->line_dropped = 0;
    memset(&ob->head_tok, 0, sizeof ob->head_tok);
    ob->tail_len = 0; ob->tcur_len = 0; ob->tcur_col = 0; ob->tcur_charged = 0;
    ob->tail_wrapped = 0;
    memset(&ob->tail_tok, 0, sizeof ob->tail_tok);
}

// Append raw bytes to the rolling tail, keeping at least the last `last_limit`
// bytes. Compaction is deferred until the 2x buffer fills; ob_tail_flush trims
// any slack down to `last_limit` before reading.
static void ob_tail_push_raw(out_policy_t *ob, const uint8_t *d, size_t n) {
    size_t cap = ob->last_limit;
    if (cap == 0) return;
    if (cap > OB_TAIL_CAP) cap = OB_TAIL_CAP;  // defensive; last_limit ≤ OB_STREAM_LAST today
    if (n >= cap) {
        if (n > cap || ob->tail_len > 0) ob->tail_wrapped = 1;
        memcpy(ob->tail, d + (n - cap), cap);
        ob->tail_len = cap;
        return;
    }
    if (ob->tail_len + n > OB_TAIL_CAP) {
        ob->tail_wrapped = 1;
        size_t keep = cap - n;
        memmove(ob->tail, ob->tail + (ob->tail_len - keep), keep);
        ob->tail_len = keep;
    }
    memcpy(ob->tail + ob->tail_len, d, n);
    ob->tail_len += n;
}

// Feed bytes into the tail through the terminal collapse: the current line
// builds in tcur (overwritten in place on `\r`), and moves into the rolling
// tail once its `\n` arrives, so the tail holds what a terminal would show.
static size_t ob_tail_push(out_policy_t *ob, const uint8_t *d, size_t n) {
    size_t effective = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = d[i];
        switch (cr_feed(&ob->tail_tok, c)) {
        case CR_NL:
            ob_tail_push_raw(ob, ob->tcur, ob->tcur_len);
            ob_tail_push_raw(ob, (const uint8_t *)"\n", 1);
            ob->tcur_len = 0; ob->tcur_col = 0; ob->tcur_charged = 0;
            effective++;
            break;
        case CR_CR:    ob->tcur_col = 0; break;
        case CR_ERASE: ob->tcur_len = ob->tcur_col; break;
        case CR_ESC:   break;
        case CR_TEXT:
            if (ob->tcur_col >= OB_TCUR_CAP) {
                // ponytail: a >4k line spills to the raw tail uncollapsed —
                // content is kept, only redraws on such a line stay verbatim.
                ob_tail_push_raw(ob, ob->tcur, ob->tcur_len);
                ob->tcur_len = 0; ob->tcur_col = 0; ob->tcur_charged = 0;
            }
            ob->tcur[ob->tcur_col++] = c;
            if (ob->tcur_col > ob->tcur_len) ob->tcur_len = ob->tcur_col;
            if (ob->tcur_len > ob->tcur_charged) { ob->tcur_charged = ob->tcur_len; effective++; }
            break;
        }
    }
    return effective;
}

// Flush the unterminated tail line and trim any uncompacted slack down to
// `last_limit` bytes (end of step / before a pause).
static void ob_tail_flush(out_policy_t *ob) {
    if (ob->tcur_len > 0) {
        ob_tail_push_raw(ob, ob->tcur, ob->tcur_len);
        ob->tcur_len = 0; ob->tcur_col = 0; ob->tcur_charged = 0;
    }
    if (ob->tail_len > ob->last_limit) {
        ob->tail_wrapped = 1;
        memmove(ob->tail, ob->tail + (ob->tail_len - ob->last_limit), ob->last_limit);
        ob->tail_len = ob->last_limit;
    }
}

// Write " ...[+N chars]" for the bytes dropped on the current line (if any)
// into `out`, reset the count, return the bytes written.
static size_t ob_line_suffix(out_policy_t *ob, uint8_t *out, size_t room) {
    if (ob->line_dropped == 0) return 0;
    int m = snprintf((char *)out, room, " ...[+%zu chars]", ob->line_dropped);
    ob->line_dropped = 0;
    return (m > 0 && (size_t)m < room) ? (size_t)m : 0;
}

// Emit `n` raw bytes through the per-line width cap, tracking the terminal
// column (col/line_len/head_tok persist across calls so a line can span PTY
// reads). Escapes pass through uncounted; `\r` / CSI G rewind the column so a
// redrawn line is capped on its visible width, not on the sum of its frames.
// Returns the number of EFFECTIVE bytes added — what a terminal would end up
// showing — which is what the head/total accounting counts.
static size_t ob_emit_capped(edge_t *e, session_t *s, const uint8_t *d, size_t n) {
    out_policy_t *ob = &s->ob;
    if (n == 0) return 0;
    size_t cap = n * 2 + 64;
    uint8_t *out = malloc(cap);
    if (!out) { send_output_bytes(e, s, d, n); return n; }  // degrade to uncapped
    size_t u = 0, effective = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t c = d[i];
        switch (cr_feed(&ob->head_tok, c)) {
        case CR_NL:
            u += ob_line_suffix(ob, out + u, cap - u);
            out[u++] = '\n';
            ob->col = 0; ob->line_len = 0; ob->line_charged = 0;
            effective++;
            break;
        case CR_CR:
            // The suffix goes BEFORE the \r: a PTY ends lines with \r\n, and a
            // suffix after the \r is a redraw from column 0 once the backend
            // collapses carriage returns — it overwrote the line's first chars.
            u += ob_line_suffix(ob, out + u, cap - u);
            out[u++] = c;
            ob->col = 0;
            break;
        case CR_ERASE:
            out[u++] = c;
            ob->line_len = ob->col;
            break;
        case CR_ESC:
            out[u++] = c;
            break;
        case CR_TEXT:
            if (ob->col < ob->line_limit) {
                out[u++] = c;
                if (ob->col == ob->line_len) ob->line_len++;  // extends the visible line
                // A redraw (erase + rewrite) is free: only new high-water width counts.
                // ponytail: an erased-then-shorter line is never refunded — a
                // small over-count, never an under-count, so "truncated" is
                // if anything conservative.
                if (ob->line_len > ob->line_charged) { ob->line_charged = ob->line_len; effective++; }
                ob->col++;
            } else {
                ob->line_dropped++;
            }
            break;
        }
    }
    if (u > 0) send_output_bytes(e, s, out, u);
    ob->head_raw += u;  // what was sent, not what was read: a line-capped flood costs little
    free(out);
    return effective;
}

// Feed RUN output bytes: stream the head (line-capped), roll the rest into the
// tail. Drives s->ob; all RUN-path output goes through here.
#define BG_PRE_CAP (64 * 1024)
static void bg_pre_append(session_t *s, const uint8_t *d, size_t n) {
    if (!s->bg_pre && !(s->bg_pre = malloc(BG_PRE_CAP))) return;
    if (n >= BG_PRE_CAP) {
        s->bg_pre_dropped |= s->bg_pre_len > 0 || n > BG_PRE_CAP;
        memcpy(s->bg_pre, d + (n - BG_PRE_CAP), BG_PRE_CAP);
        s->bg_pre_len = BG_PRE_CAP;
        return;
    }
    if (s->bg_pre_len + n > BG_PRE_CAP) {
        size_t drop = s->bg_pre_len + n - BG_PRE_CAP;
        memmove(s->bg_pre, s->bg_pre + drop, s->bg_pre_len - drop);
        s->bg_pre_len -= drop;
        s->bg_pre_dropped = 1;
    }
    memcpy(s->bg_pre + s->bg_pre_len, d, n);
    s->bg_pre_len += n;
}
static void bg_pre_free(session_t *s) {
    free(s->bg_pre); s->bg_pre = NULL; s->bg_pre_len = 0; s->bg_pre_dropped = 0;
}

static void ob_feed(edge_t *e, session_t *s, const uint8_t *d, size_t n);
static void ob_append(edge_t *e, session_t *s, const uint8_t *d, size_t n) {
    if (n == 0) return;
    // Prompt tail sees every step byte, including those past head_limit that
    // are only kept for the truncation tail — otherwise a prompt printed after
    // 10k of build log would be invisible to the awaiting-input probe.
    otail_append(s, d, n);
    if (s->bg_on_park && !s->bg) bg_pre_append(s, d, n);
    // Background task: the file is the whole log; no OUTPUT frames, no caps.
    // Same token scrub OUTPUT frames get (flush_output), on a copy: `d` may
    // still be scanned by the caller.
    if (s->bg) {
        uint8_t cp[BUF_SIZE];
        for (size_t off = 0; off < n; ) {
            size_t k = n - off < sizeof cp ? n - off : sizeof cp;
            memcpy(cp, d + off, k);
            redact_token(e, cp, k);
            bg_task_write(&s->bgt, cp, k);
            off += k;
        }
        return;
    }
    ob_feed(e, s, d, n);
}

// The output policy proper: stream the head (line-capped), roll the rest into
// the tail. Also replays a finished task's log (bg_policy_output).
static void ob_feed(edge_t *e, session_t *s, const uint8_t *d, size_t n) {
    out_policy_t *ob = &s->ob;
    const uint8_t *p = d; size_t rem = n;
    if (ob->head_limit == OB_NOLIMIT) {
        ob->total_len += ob_emit_capped(e, s, p, rem);
        return;
    }
    // Stream raw bytes while the EFFECTIVE head is under the limit and the
    // free bytes under OB_HEAD_FREE_CAP. The limit is checked per PTY read
    // (not per byte), so the head may overshoot by one read.
    while (rem > 0 && ob->head_len < ob->head_limit && ob->head_raw - ob->head_len < OB_HEAD_FREE_CAP) {
        // Feed at most `room` raw bytes: effective ≤ raw, so this cannot
        // overshoot the limit by more than one chunk's worth of redraws.
        size_t room = ob->head_limit - ob->head_len;
        size_t free_room = OB_HEAD_FREE_CAP - (ob->head_raw - ob->head_len);
        size_t take = rem < room ? rem : room;
        if (take > free_room) take = free_room;
        size_t eff = ob_emit_capped(e, s, p, take);
        ob->head_len += eff; ob->total_len += eff;
        p += take; rem -= take;
    }
    if (rem > 0) {
        // The cut may land inside an escape sequence: the tail continues it
        // instead of storing its remainder as text.
        if (!ob->truncated) ob->tail_tok = ob->head_tok;
        ob->truncated = 1;
        ob->total_len += ob_tail_push(ob, p, rem);
    }
}

// Emit the truncation notice + tail once, at end-of-step (or before a pause).
// No-op when nothing was dropped. send_step_done reads ob->truncated for the
// frame flag, so call this just before it.
static void ob_close(edge_t *e, session_t *s);
static void ob_finish(edge_t *e, session_t *s) {
    if (!s->bg) ob_close(e, s);   // a task's output is in its .output file
}
static void ob_close(edge_t *e, session_t *s) {
    out_policy_t *ob = &s->ob;
    if (ob->tail_lines > 0) {
        // Stripped `| tail -N`: emit the last N lines of what rolled through
        // (≤ last_limit bytes — a huge-line tail yields fewer lines). The
        // agent gets exactly what it asked for, so this is not a truncation.
        ob_tail_flush(ob);
        size_t p = ob->tail_len;
        if (p > 0 && ob->tail[p - 1] == '\n') p--;
        long seen = 0;
        while (p > 0 && !(ob->tail[p - 1] == '\n' && ++seen == ob->tail_lines)) p--;
        if (p == 0 && ob->tail_wrapped) {
            // Asked for more lines than the rolling buffer held: say so, and
            // keep the frame's truncated flag honest (first line may be partial).
            ob->truncated = 1;
            char notice[96];
            int m = snprintf(notice, sizeof notice,
                             "[tail -%ld: only the last %d chars were kept]\n", ob->tail_lines, OB_STREAM_LAST);
            if (m > 0) send_output_bytes(e, s, (const uint8_t *)notice, (size_t)m);
        } else {
            ob->truncated = 0;
        }
        if (ob->tail_len > p) {
            ob->col = 0; ob->line_len = 0; ob->line_charged = 0; ob->line_dropped = 0;
            memset(&ob->head_tok, 0, sizeof ob->head_tok);
            ob_emit_capped(e, s, ob->tail + p, ob->tail_len - p);
            if (ob->line_limit != OB_NOLIMIT && ob->line_dropped > 0) {
                char suf[32];
                int k = snprintf(suf, sizeof suf, " ...[+%zu chars]", ob->line_dropped);
                if (k > 0) send_output_bytes(e, s, (const uint8_t *)suf, (size_t)k);
                ob->line_dropped = 0;
            }
        }
        ob->tail_len = 0;
        return;
    }
    if (!ob->truncated || ob->notice_sent) return;
    ob->notice_sent = 1;
    ob_tail_flush(ob);
    size_t dropped = ob->total_len > ob->head_len + ob->tail_len
                   ? ob->total_len - ob->head_len - ob->tail_len : 0;
    char notice[96];
    int m = snprintf(notice, sizeof notice, "\n\n... [truncated %zu chars] ...\n\n", dropped);
    if (m > 0) send_output_bytes(e, s, (const uint8_t *)notice, (size_t)m);
    if (ob->tail_len > 0) {
        // Tail is its own block — start a fresh line-cap column state.
        ob->col = 0; ob->line_len = 0; ob->line_charged = 0; ob->line_dropped = 0;
        memset(&ob->head_tok, 0, sizeof ob->head_tok);
        ob_emit_capped(e, s, ob->tail, ob->tail_len);
        if (ob->line_limit != OB_NOLIMIT && ob->line_dropped > 0) {
            char suf[32];
            int k = snprintf(suf, sizeof suf, " ...[+%zu chars]", ob->line_dropped);
            if (k > 0) send_output_bytes(e, s, (const uint8_t *)suf, (size_t)k);
            ob->line_dropped = 0;
        }
    }
}

// Strip ANSI/VT escape sequences from buf in place (see vt_state_t). Keeps
// \r\n\t and every printable byte; drops CSI/OSC/charset sequences and lone
// control escapes. Returns the surviving length.
static size_t vt_strip(vt_state_t *st, uint8_t *buf, size_t len) {
    size_t w = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = buf[i];
        switch (*st) {
        case VT_TEXT:
            if (c == 0x1b) { *st = VT_ESC; break; }
            buf[w++] = c;
            break;
        case VT_ESC:
            if (c == '[')                          *st = VT_CSI;
            else if (c == ']')                     *st = VT_OSC;
            else if (c=='('||c==')'||c=='*'||c=='+') *st = VT_CHARSET;
            else                                   *st = VT_TEXT;  // 2-byte ESC seq
            break;
        case VT_CSI:
            // Parameter/intermediate bytes 0x20..0x3F, final byte 0x40..0x7E.
            // CSI G (cursor to column 1) is how ConPTY/npm redraw a line;
            // keep that one as a `\r` so the output policy still sees the
            // redraw (erase-line is dropped: an equal-width rewrite covers it).
            if (c >= 0x40 && c <= 0x7e) { *st = VT_TEXT; if (c == 'G') buf[w++] = '\r'; }
            else *st = (c == '0' || c == '1') ? VT_CSI_COL1 : VT_CSI_OTHER;
            break;
        case VT_CSI_COL1:
            if (c >= 0x40 && c <= 0x7e) { *st = VT_TEXT; if (c == 'G') buf[w++] = '\r'; }
            else *st = VT_CSI_OTHER;  // second parameter byte ⇒ not column 1
            break;
        case VT_CSI_OTHER:
            if (c >= 0x40 && c <= 0x7e) *st = VT_TEXT;
            break;
        case VT_OSC:
            if (c == 0x07)      *st = VT_TEXT;     // BEL terminator
            else if (c == 0x1b) *st = VT_OSC_ESC;  // maybe ST (ESC \)
            break;
        case VT_OSC_ESC:
            *st = (c == '\\') ? VT_TEXT : VT_OSC;
            break;
        case VT_CHARSET:
            *st = VT_TEXT;
            break;
        }
    }
    return w;
}

// BRIDGE_DEBUG_PTY=1 ⇒ raw PTY read dumps (see forward_pty_output). Read once:
// this sits in the hot read path.
static int debug_pty_enabled(void) {
    static int cached = -1;
    if (cached < 0) {
        const char *v = getenv("BRIDGE_DEBUG_PTY");
        cached = (v && strcmp(v, "1") == 0);
    }
    return cached;
}

// Returns the number of bytes read this call (0 on EAGAIN/no data), so the
// caller can keep draining while a full buffer suggests more is pending.
static long forward_pty_output(edge_t *e, session_t *s) {
    long n_read = bridge_pty_read(&s->pty, e->pty_buf, sizeof(e->pty_buf));
    if (n_read <= 0) return 0;
    s->last_active_ms = monotonic_ms();
    long n = n_read;
    // Diagnostics for drain/sentinel bugs (how the ConPTY newline-as-cursor-
    // move bug was found): dumps RAW pre-strip, pre-drain bytes — i.e. the
    // echoed wrapper WITH the device session token, and whatever the command
    // prints. Never enable on a machine whose stderr you don't own; opt in
    // deliberately with BRIDGE_DEBUG_PTY=1 (any other value is off).
    if (debug_pty_enabled()) {
        char line[2048];
        int p = snprintf(line, sizeof line, "pty[%.8s] drain=%d state=%d tail=%zu read %ld: ",
                         s->session_id, s->draining_begin, (int)s->state, s->tail_len, n_read);
        for (long i = 0; i < n_read && p < (int)sizeof line - 8; i++) {
            unsigned char c = e->pty_buf[i];
            if (c == 27)      p += snprintf(line + p, sizeof line - p, "\\e");
            else if (c < 32)  p += snprintf(line + p, sizeof line - p, "\\x%02x", c);
            else              line[p++] = (char)c;
        }
        fprintf(stderr, "%.*s\n", p, line);  // one write: readable under load
        }
#ifdef _WIN32
    // ConPTY injects escapes mid-stream (even inside the sentinel). Strip
    // before anything scans or forwards these bytes. The READ count is what
    // the caller wants back ("a full buffer means more may be pending"), so
    // it stays separate from the surviving byte count `n`.
    n = (long)vt_strip(&s->vt, e->pty_buf, (size_t)n);
    if (n == 0) return n_read;
#endif

    int appended = 0;  // bytes already funneled into tail_buf by the drain

    if (s->draining_begin) {
        tail_append(s, e->pty_buf, (size_t)n);
        appended = 1;
        if (!begin_drain_scan(s)) return n_read;  // still draining — all bytes dropped/held
        if (s->tail_len == 0) return n_read;      // drain done, nothing left over
    }

    if (s->state != SESS_RUNNING) {
        if (appended) {
            send_output_bytes(e, s, s->tail_buf, s->tail_len);
            s->tail_len = 0;
        } else {
            send_output_bytes(e, s, e->pty_buf, (size_t)n);
        }
        return n_read;
    }

    // PTY echo is OFF on this session (set at spawn), so what we read is the
    // command's actual output followed by our sentinel line. Funnel through
    // tail_buf to handle a sentinel that straddles read() boundaries.
    if (!appended) tail_append(s, e->pty_buf, (size_t)n);

    ssize_t found = find_sentinel(s);
    if (found < 0) {
        // Hold back only a trailing sentinel prefix — it could complete in
        // the next read. Everything else goes out now (a prompt with no
        // newline would otherwise sit here until the step ends).
        size_t keep = sentinel_holdback_sep(s);
        size_t emit = s->tail_len - keep;
        if (emit > 0) {
            ob_append(e, s, s->tail_buf, emit);
            memmove(s->tail_buf, s->tail_buf + emit, s->tail_len - emit);
            s->tail_len -= emit;
        }
        return n_read;
    }

    // Strict result-line parse: require "<sentinel>:<int>:" (current
    // wrappers) or "<sentinel>:<int> *\r?\n" (legacy). Anything else (e.g. a
    // sentinel-shaped string in user output without the suffix) is treated
    // as ordinary output and we keep scanning past it.
    size_t after = (size_t)found + s->sentinel_len;
    int reject = 0;
    int has_code = 0, exit_code = 0;

    if (after >= s->tail_len) {
        // Could still be ours — wait for more bytes.
        // Fall through to "hold" path below.
    } else if (s->tail_buf[after] != ':') {
        reject = 1;
    } else {
        size_t p = after + 1;
        int sign = 1;
        if (p < s->tail_len && s->tail_buf[p] == '-') { sign = -1; p++; }
        long v = 0; int any = 0;
        while (p < s->tail_len && s->tail_buf[p] >= '0' && s->tail_buf[p] <= '9') {
            v = v * 10 + (s->tail_buf[p] - '0'); p++; any = 1;
        }
        // The wrapper closes the code with a ':' ("<sentinel>:<rc>:\n"): a
        // printable terminator survives ConPTY, the '\n' does not always —
        // after a native app's ^C traceback conhost renders it as a cursor
        // move ("__:130\e[17;1H", stripped by vt_strip) and the step hung
        // until its deadline parked it, the sentinel leaked into output.
        if (any && p < s->tail_len && s->tail_buf[p] == ':') {
            has_code = 1;
            exit_code = (int)(sign * v);
        }
        // ConPTY repaints the line and pads it with spaces to the width it
        // last drew ("__:0        \r\n"); rejecting that left the step running
        // until its deadline parked it, with the sentinel leaked into output.
        while (any && p < s->tail_len && s->tail_buf[p] == ' ') p++;
        if (has_code) {
            // ':'-terminated — done; the line ending (if any yet) is dropped below.
        } else if (p >= s->tail_len) {
            // Read ended inside the code ("…__:", "…__:-", "…__:13") — the
            // rest is in flight; rejecting here lost the sentinel → hang.
        } else if (!any) {
            reject = 1;
        } else if (s->tail_buf[p] == '\r' && p + 1 >= s->tail_len) {
            // Saw \r, need \n — hold.
        } else if (s->tail_buf[p] == '\n' || (s->tail_buf[p] == '\r' && s->tail_buf[p + 1] == '\n')) {
            has_code = 1;
            exit_code = (int)(sign * v);
        } else {
            reject = 1;  // garbage after digits — not our line
        }
    }

    if (reject) {
        // Treat this sentinel position as ordinary output and resume scanning
        // after the first byte of the false candidate.
        size_t skip = (size_t)found + 1;
        ob_append(e, s, s->tail_buf, skip);
        memmove(s->tail_buf, s->tail_buf + skip, s->tail_len - skip);
        s->tail_len -= skip;
        // Loop hint: caller will run again on next read; if more sentinel
        // candidates already in tail, they'll be discovered then.
        return n_read;
    }

    if (!has_code) {
        // Incomplete line — emit pre-sentinel bytes, keep candidate.
        // Drop the leading separator our printf injected ("\n" or "\r\n").
        size_t trim_back = 0;
        if (found >= 2 && s->tail_buf[found - 2] == '\r' && s->tail_buf[found - 1] == '\n') trim_back = 2;
        else if (found >= 1 && s->tail_buf[found - 1] == '\n') trim_back = 1;
        size_t emit = (size_t)found - trim_back;
        if (emit > 0) ob_append(e, s, s->tail_buf, emit);
        size_t keep = s->tail_len - (size_t)found;
        memmove(s->tail_buf, s->tail_buf + (size_t)found, keep);
        s->tail_len = keep;
        return n_read;
    }

    // Success. Emit pre-sentinel bytes minus the injected separator.
    size_t trim_back = 0;
    if (found >= 2 && s->tail_buf[found - 2] == '\r' && s->tail_buf[found - 1] == '\n') trim_back = 2;
    else if (found >= 1 && s->tail_buf[found - 1] == '\n') trim_back = 1;
    size_t pre = (size_t)found - trim_back;
    if (pre > 0) ob_append(e, s, s->tail_buf, pre);

    // Bytes after the result line in this read (its '\n') are dropped by
    // run_finish; in a persistent session a '\n' split into the next read
    // reaches the idle path as stray OUTPUT (no blockId) — harmless.
    ob_finish(e, s);  // emit truncation notice + tail (no-op if nothing dropped)
    if (s->cmd_mode && !s->bg) {
        // Make the degraded mode unmissable for the agent on every step.
        static const char notice[] =
            "\n[cmd.exe limited mode - POSIX shell missing; bridge is provisioning busybox "
            "in the background. For full functionality install Git for Windows "
            "(https://git-scm.com/download/win) or set BRIDGE_SHELL, then restart the bridge]\n";
        send_output_bytes(e, s, (const uint8_t *)notice, sizeof notice - 1);
    }
    if (s->bg) send_task_exit(e, s, has_code, exit_code);
    else send_step_done(e, s, has_code, exit_code, /*timedOut=*/0);
    // run_finish drops the run to SESS_IDLE, and for one-shot sessions also
    // closes the PTY + clears s->active — so the caller's drain loop must
    // re-check s->active before reading again.
    run_finish(s);
    return n_read;
}

// ── Command dispatch ────────────────────────────────────────────────────────

// ── Off-loop jobs ───────────────────────────────────────────────────────────
// Bodies run in a re-executed worker process (`<self> __job <kind>`) and may
// only produce JSON via `emit` — never touch WS or Noise state. The main loop
// forwards the frames in jobs_frame_cb below.

// Backend waits 240s for the scan result; die a little earlier so a wedged
// probe surfaces as our error rather than the backend's timeout.
#define SCAN_JOB_TIMEOUT_MS     230000
// preview.c bounds its own fetch at 20s; this is the outer safety net. Kept
// under the backend's 30s relay timeout so a wedged worker surfaces as our
// error frame rather than the backend's TIMEOUT.
#define PREVIEW_JOB_TIMEOUT_MS  26000

static int scan_job_body(const char *payload, size_t payload_len,
                         bridge_job_emit_fn emit, void *ctx) {
    char *result = malloc(MAX_MSG);
    if (!result) return -1;
    bridge_scan_stats_t stats;
    int n = bridge_scan_tools(payload, payload_len, result, MAX_MSG, &stats);
    int rc = -1;
    if (n > 0) {
        // Stats are the worker's to log — it's the side that measured them.
        fprintf(stderr, "✓ Probed CLI tools: %d installed, %d/%d authenticated (of tools with auth)\n",
                stats.installed, stats.authenticated, stats.auth_applicable);
        rc = emit(ctx, result, (size_t)n);
    }
    free(result);
    return rc;
}

static int preview_job_body(const char *payload, size_t payload_len,
                            bridge_job_emit_fn emit, void *ctx) {
    // preview_emit_fn and bridge_job_emit_fn share a signature by design.
    // handle_request always ends the stream (terminal chunk or error frame),
    // so reaching the end means the protocol completed.
    bridge_preview_handle_request(payload, payload_len, emit, ctx);
    return 0;
}

// Worker entry: `<self> __job <kind>`. Runs before any daemon setup, so a
// worker never opens a socket, loads credentials or touches the WS state.
static int cmd_job_worker(const char *kind_s) {
    bridge_policy_load();   // scan bodies shell out: they're jailed like a RUN
    switch (atoi(kind_s)) {
        case BRIDGE_JOB_SCAN:    return bridge_job_worker_main(scan_job_body);
        case BRIDGE_JOB_PREVIEW: return bridge_job_worker_main(preview_job_body);
        case BRIDGE_JOB_CLOUD_SSH_KEY:    return bridge_job_worker_main(cloud_ssh_key_job);
        case BRIDGE_JOB_CLOUD_SSH_CONFIG: return bridge_job_worker_main(cloud_ssh_config_job);
        default:                 return 2;
    }
}

// Terminal preview error frame, built parent-side when a job can't even start
// (or dies) — same shape preview.c emits for in-fetch failures.
static void send_preview_error(edge_t *e, const char *rid, size_t rid_len,
                               const char *message) {
    char buf[512]; size_t u = 0;
    if (json_emit_raw(buf, sizeof buf, &u, "{", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "type", "preview:http_response_chunk", -1, 0) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, ",\"payload\":{", 12) < 0 ||
        jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 0) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "seq", "0", 1) < 0 ||
        jfield_raw(buf, sizeof buf, &u, "done", "true", 1) < 0 ||
        jfield_str(buf, sizeof buf, &u, "error", message, -1, 1) < 0 ||
        json_emit_raw(buf, sizeof buf, &u, "}}", 2) < 0) return;
    send_json(e, buf, u);
}

// One frame from a worker: already a complete JSON message, so Noise-encrypt
// and enqueue as-is. The TX queue absorbs a full 3.5MB preview response
// (~4.8MB base64 < WS_TX_MAX 8MB); ws_ensure_tx_room drains when full.
// Returning -1 on a failed send stops the job, so we never claim success for
// bytes the transport dropped.
static int jobs_frame_cb(void *ctx, const bridge_job_t *j,
                         const char *data, size_t len) {
    edge_t *e = ctx;
    if (j->kind == BRIDGE_JOB_SCAN) {
        // The scan emits the bare result object; wrap it in the RPC envelope.
        return send_function_call_result(e, j->rid, j->rid_len, j->aid, j->aid_len,
                                         j->eid, j->eid_len, data, len);
    }
    return send_json(e, data, len);
}

static void jobs_done_cb(void *ctx, const bridge_job_t *j, int ok, const char *err) {
    edge_t *e = ctx;
    if (j->kind == BRIDGE_JOB_CLOUD_SSH_CONFIG && j->frames == 0) {
        // The worker died before its verdict: the backend is still waiting.
        char buf[160];
        int n = cloud_ssh_ready_json(j->rid, 0, buf, sizeof buf);
        if (n > 0) send_json(e, buf, (size_t)n);
    }
    if (j->kind == BRIDGE_JOB_CLOUD_SSH_KEY || j->kind == BRIDGE_JOB_CLOUD_SSH_CONFIG) {
        if (!ok) fprintf(stderr, "cloud-ssh: worker failed (%s)\n", err ? err : "unknown");
        return;
    }
    if (ok) return;
    if (j->kind == BRIDGE_JOB_SCAN) {
        char msg[192];
        snprintf(msg, sizeof msg, "scan_tools failed (%s)", err ? err : "unknown");
        send_function_call_error(e, j->rid, j->rid_len, j->aid, j->aid_len,
                                 j->eid, j->eid_len, msg);
        fprintf(stderr, "CLI tool probe failed: %s\n", err ? err : "unknown");
        return;
    }
    // Preview: the worker always ends its own stream, so an unclean finish
    // means the terminal frame never made it — the backend is still waiting
    // and needs one from us, even if earlier chunks did get through.
    if (j->rid_len) {
        char msg[192];
        snprintf(msg, sizeof msg, "preview: fetch failed (%s)", err ? err : "unknown");
        send_preview_error(e, j->rid, j->rid_len, msg);
    }
}

// ── Native cloud SSH (cloud_ssh.h) ───────────────────────────────────────────
// Only the persistent, pinned, policy-free PC daemon takes part (e->cloud_ssh
// is decided once in main() and advertised as identity.cloudSsh). The disk
// and ssh work runs in job workers; one of each kind at a time, so the
// backend's 5-minute re-offer can never pile up workers.
#define CLOUD_SSH_KEY_TIMEOUT_MS     30000
#define CLOUD_SSH_CONFIG_TIMEOUT_MS  60000

static int handle_cloud_ssh(edge_t *e, int offer, const char *msg, size_t msg_len) {
    if (!e->cloud_ssh || !e->pinned) {
        fprintf(stderr, "cloud-ssh: ignoring %s (not enabled on this bridge)\n",
                offer ? "offer" : "config");
        return 0;
    }
    char buf[640];
    if (offer) {
        if (bridge_jobs_count(&e->jobs, BRIDGE_JOB_CLOUD_SSH_KEY) > 0) return 0;
        int n = snprintf(buf, sizeof buf, "{\"profile\":\"%s\"}", login_get_profile());
        if (n > 0 && (size_t)n < sizeof buf &&
            bridge_job_start(&e->jobs, BRIDGE_JOB_CLOUD_SSH_KEY, buf, (size_t)n, monotonic_ms(),
                             CLOUD_SSH_KEY_TIMEOUT_MS, NULL, 0, NULL, 0, NULL, 0) != 0)
            fprintf(stderr, "cloud-ssh: failed to start key worker\n");
        return 0;
    }
    cloud_ssh_cfg_t c; const char *err;
    if (cloud_ssh_parse_config(msg, msg_len, &c, &err) != 0) {
        fprintf(stderr, "cloud-ssh: rejected config (%s)\n", err);
        // A readable cloudDeviceId still gets a verdict so the backend settles.
        size_t idl = 0;
        if (json_get_str_decoded(msg, msg_len, "cloudDeviceId", buf, 64, &idl) &&
            cloud_ssh_valid_uuid(buf, idl)) {
            char r[160]; int n = cloud_ssh_ready_json(buf, 0, r, sizeof r);
            if (n > 0) send_json(e, r, (size_t)n);
        }
        return 0;
    }
    if (bridge_jobs_count(&e->jobs, BRIDGE_JOB_CLOUD_SSH_CONFIG) > 0) {
        fprintf(stderr, "cloud-ssh: config already being applied; ignoring duplicate\n");
        return 0;
    }
    snprintf(c.profile, sizeof c.profile, "%s", login_get_profile());
    int n = cloud_ssh_build_payload(&c, buf, sizeof buf);
    // rid carries the cloudDeviceId so a dead worker still yields ready:false.
    if (n < 0 || bridge_job_start(&e->jobs, BRIDGE_JOB_CLOUD_SSH_CONFIG, buf, (size_t)n, monotonic_ms(),
                                  CLOUD_SSH_CONFIG_TIMEOUT_MS, c.device_id, strlen(c.device_id),
                                  NULL, 0, NULL, 0) != 0) {
        char r[160]; int m = cloud_ssh_ready_json(c.device_id, 0, r, sizeof r);
        if (m > 0) send_json(e, r, (size_t)m);
    }
    return 0;
}

// Report keep-awake {enabled, active} (keep_awake.h) once identity is out.
static void send_keep_awake_state(edge_t *e) {
    char buf[96];
    int n = keep_awake_state_json(buf, sizeof buf);
    if (n > 0 && e->identity_sent) (void)send_json(e, buf, (size_t)n);
}

// Signed grants (grant.h): 1 = the frame may proceed. In enforce mode a
// refused frame is answered in the shape its caller is waiting on, so
// nothing hangs until a timeout. Local runs come from this machine's own
// user, not the backend, and need no grant.
static int grant_gate(edge_t *e, const char *type, size_t type_len, const char *msg, size_t msg_len,
                      const char *bid, size_t bid_len) {
    static const char WHY[] = "GRANT_REQUIRED: this machine runs backend requests only with a grant signed by one of its owner's trusted devices";
    if (e->local_now || !bridge_grant_gated(type, type_len)) return 1;
    int64_t now = (int64_t)time(NULL);
    int live = bridge_grant_live(now);               // also picks up a changed key file
    grant_mode_t mode = bridge_grant_mode();
    if (mode == GRANT_OFF || live) return 1;
    if (type_len == 3 && memcmp(type, "run", 3) == 0) {     // a command signed ahead needs no live grant
        const char *why = bridge_order_check(msg, msg_len, e->device_id, now);
        if (!why) return 1;
        if (*why) fprintf(stderr, "grant: signed command not accepted: %s\n", why);
    }
    if (mode == GRANT_LOG) {
        static int64_t last; static unsigned held;
        if (now - last >= 10) {                       // data frames would flood the log
            fprintf(stderr, "grant: would refuse %.*s (no live grant; %u more since last report)\n", (int)type_len, type, held);
            last = now; held = 0;
        } else held++;
        return 1;
    }
    const char *payload = NULL, *rid = NULL, *aid = NULL, *eid = NULL, *sid = NULL;
    size_t payload_len = 0, rid_len = 0, aid_len = 0, eid_len = 0, sid_len = 0;
    int has_payload = json_get_obj(msg, msg_len, "payload", &payload, &payload_len);
    if (has_payload &&
        json_get_str(payload, payload_len, "requestId", &rid, &rid_len) && rid_len > 0 &&
        type_len > 14 && memcmp(type, "FUNCTION_CALL_", 14) == 0) {
        json_get_str(payload, payload_len, "agentId", &aid, &aid_len);
        json_get_str(payload, payload_len, "edgeId", &eid, &eid_len);
        send_function_call_error(e, rid, rid_len, aid, aid_len, eid, eid_len, WHY);
    } else if (has_payload && type_len == 20 && memcmp(type, "preview:http_request", 20) == 0 &&
               json_get_str(payload, payload_len, "requestId", &rid, &rid_len) && is_valid_id(rid, rid_len)) {
        send_req_error(e, NULL, 0, rid, rid_len, "GRANT_REQUIRED", WHY + 16);
    } else if (has_payload &&
               ((type_len == 16 && memcmp(type, "preview:tcp_open", 16) == 0) ||
                (type_len == 15 && memcmp(type, "preview:ws_open", 15) == 0)) &&
               json_get_str(payload, payload_len, "streamId", &rid, &rid_len) && is_valid_id(rid, rid_len)) {
        const char *reply_type = (type_len == 16) ? "preview:tcp_opened" : "preview:ws_opened";
        char buf[512]; size_t u = 0;
        if (json_emit_raw(buf, sizeof buf, &u, "{\"type\":", 8) == 0 &&
            json_emit_str(buf, sizeof buf, &u, reply_type, -1) == 0 &&
            json_emit_raw(buf, sizeof buf, &u, ",\"payload\":{\"streamId\":", 23) == 0 &&
            json_emit_str(buf, sizeof buf, &u, rid, (long)rid_len) == 0 &&
            json_emit_raw(buf, sizeof buf, &u, ",\"error\":", 9) == 0 &&
            json_emit_str(buf, sizeof buf, &u, WHY, -1) == 0 &&
            json_emit_raw(buf, sizeof buf, &u, "}}", 2) == 0) {
            (void)send_json(e, buf, u);
        }
    } else if (!bid && json_get_str(msg, msg_len, "requestId", &rid, &rid_len) && is_valid_id(rid, rid_len)) {
        send_req_error(e, NULL, 0, rid, rid_len, "GRANT_REQUIRED", WHY + 16);
    } else {
        int has_sid = !bid && json_get_str(msg, msg_len, "sessionId", &sid, &sid_len) && is_valid_id(sid, sid_len);
        send_error(e, has_sid ? sid : NULL, sid_len, bid, bid_len, "GRANT_REQUIRED", WHY + 16);
    }
    return 0;
}

static int handle_command(edge_t *e, const char *msg, size_t msg_len) {
    const char *type = NULL; size_t type_len = 0;
    if (!json_get_str(msg, msg_len, "type", &type, &type_len)) return 0;

    const char *bid = NULL; size_t bid_len = 0;
    int has_bid = json_get_str(msg, msg_len, "blockId", &bid, &bid_len);
    if (has_bid && !is_valid_id(bid, bid_len))
        return send_error(e, NULL, 0, NULL, 0, "INVALID_BLOCK_ID",
                          "blockId must be 1-64 chars of [A-Za-z0-9_.-]");

    #define IS(s) (type_len == sizeof(s) - 1 && memcmp(type, s, sizeof(s) - 1) == 0)

    if (IS("grant")) {
        const char *g = NULL; size_t g_len = 0;
        json_get_str(msg, msg_len, "grant", &g, &g_len);
        const char *why = bridge_grant_accept(g, g_len, e->device_id, (int64_t)time(NULL));
        if (why) return send_error(e, NULL, 0, NULL, 0, "GRANT_INVALID", why);
        return 0;
    }
    if (IS("trust_list")) {
        const char *t = NULL; size_t t_len = 0;
        json_get_str(msg, msg_len, "trustList", &t, &t_len);
        const char *why = bridge_trust_apply(t, t_len);
        if (why && bridge_grant_mode() != GRANT_OFF) return send_error(e, NULL, 0, NULL, 0, "TRUST_INVALID", why);
        return 0;
    }
    if (!grant_gate(e, type, type_len, msg, msg_len, has_bid ? bid : NULL, bid_len)) return 0;

    if (IS("run")) {
        // Sentinel-bracketed exec. Backend never wraps; bridge owns the dance.
        // Required fields: blockId, cmdB64. `sessionId` is optional — when
        // absent, the bridge spawns a one-shot PTY and auto-closes it on
        // STEP_DONE (even if STEP_AWAITING_INPUT parked it in between).
        const char *sid = NULL; size_t sid_len = 0;
        int has_sid = json_get_str(msg, msg_len, "sessionId", &sid, &sid_len) && sid_len > 0;
        if (!has_bid || bid_len == 0)
            return send_error(e, NULL, 0, NULL, 0, "MISSING_BLOCK_ID", "run requires blockId");

        // `cmd` is base64-encoded shell text. Avoids JSON-escape ambiguity in
        // our minimal parser (no \" / \uXXXX support) and keeps binary-safe.
        const char *cmd_b64 = NULL; size_t cmd_b64_len = 0;
        if (!json_get_str(msg, msg_len, "cmdB64", &cmd_b64, &cmd_b64_len))
            return send_error(e, NULL, 0, bid, bid_len, "MISSING_CMD", "run requires cmdB64");
        char *cmd = malloc(cmd_b64_len + 4);
        if (!cmd) return send_error(e, NULL, 0, bid, bid_len, "OOM", "out of memory");
        size_t cmd_len = b64_decode(cmd_b64, cmd_b64_len, cmd, cmd_b64_len + 4);
        if (cmd_len == 0 && cmd_b64_len > 0) {
            free(cmd);
            return send_error(e, NULL, 0, bid, bid_len, "INVALID_BASE64", "cmdB64 is not valid base64");
        }
        cmd[cmd_len] = '\0';   // b64_decode does not terminate; detached spawn needs a C string
        cmdlog(e->local_now ? "local-run" : "run", msg, msg_len, cmd, cmd_len);

        // `detached`: fire-and-forget, no PTY, no session slot. The command is
        // launched outside every lifetime the bridge manages (one-shot
        // teardown, job object / pgrp kill, ConPTY close) and the step
        // completes at once. For helpers that must outlive their RUN — an
        // OAuth login's loopback callback server — where `nohup … &` is not
        // enough on Windows (TerminateJobObject + CTRL_CLOSE_EVENT reach it).
        // Output is not captured; callers redirect to a file themselves.
        int detached_val = 0;
        int detached = json_get_bool(msg, msg_len, "detached", &detached_val) && detached_val;
        if (detached && has_sid) {
            free(cmd);
            return send_error(e, NULL, 0, bid, bid_len, "INVALID_DETACHED", "detached run cannot target a sessionId");
        }
        // `background`: hand the step off as a task (bg_task.h) right after
        // delivery. `backgroundOnPark`: do the same where it would otherwise
        // park (timeout, stdin probe, detach). Either way the RUN settles
        // with STEP_BACKGROUND and the task reports TASK_EXIT later.
        int bg_now = 0, bg_park = 0;
        bg_now  = json_get_bool(msg, msg_len, "background", &bg_now) && bg_now;
        bg_park = json_get_bool(msg, msg_len, "backgroundOnPark", &bg_park) && bg_park;
        if (bg_now && detached) {
            free(cmd);
            return send_error(e, NULL, 0, bid, bid_len, "INVALID_BACKGROUND", "background and detached are exclusive");
        }
        // One-shot only: the pid is the task id and names its files, and a
        // persistent session would reuse it for the next task.
        if ((bg_now || bg_park) && has_sid) {
            free(cmd);
            return send_error(e, NULL, 0, bid, bid_len, "INVALID_BACKGROUND", "background runs cannot target a sessionId");
        }
        if (bg_now && bg_count(e) >= BG_MAX_TASKS) {
            free(cmd);
            char em[96];
            snprintf(em, sizeof em, "%d background tasks already running; stop one first", BG_MAX_TASKS);
            return send_error(e, NULL, 0, bid, bid_len, "MAX_TASKS", em);
        }

        // Resolve / allocate session. Missing sessionId ⇒ spawn one-shot.
        session_t *s = NULL;
        int created = 0;
        int adopted = 0;   // one-shot took a pre-warmed shell → wrapper needs `cd`
        if (!has_sid) {
            s = detached ? NULL : free_slot(e);
            // Array full: evict the LRU idle session to make room. Only RUN
            // sessions (which have an in-flight step) are protected.
            if (!s && !detached) s = evict_lru_idle(e);
            if (!s && !detached) {
                free(cmd);
                char errmsg[64];
                snprintf(errmsg, sizeof errmsg, "all %d sessions busy", g_max_sessions);
                return send_error(e, NULL, 0, bid, bid_len, "MAX_SESSIONS", errmsg);
            }
            // Paths can legitimately contain JSON-escaped bytes; decode properly.
            char cwd_buf[1024]; cwd_buf[0] = '\0'; size_t cwd_len = 0;
            int has_cwd = json_get_str_decoded(msg, msg_len, "cwd", cwd_buf, sizeof(cwd_buf), &cwd_len);
            // Unusable policy: no shell at all, cwd or not — the child would
            // _exit(3) anyway, but say why instead of a silent dead PTY.
            if (g_policy.active && g_policy.broken) {
                free(cmd);
                char em[2200];
                return send_error(e, NULL, 0, bid, bid_len, "POLICY_DENIED",
                                  bridge_policy_deny_msg(has_cwd ? cwd_buf : "(shell)", em, sizeof em));
            }
            if (has_cwd) {
                // Validate up front so a bad path surfaces as ERROR before we
                // spawn a doomed PTY (otherwise chdir silently fails in child).
                struct stat st;
                if (stat(cwd_buf, &st) != 0 || !S_ISDIR(st.st_mode)) {
                    free(cmd);
                    // Name the offending path: this is almost always a
                    // misconfigured workspace path, so make it self-diagnosing.
                    char em[sizeof cwd_buf + 128];
                    snprintf(em, sizeof em,
                             "configured workspace path does not exist on this machine: %s"
                             " — fix the workspace path in agent settings", cwd_buf);
                    return send_error(e, NULL, 0, bid, bid_len, "INVALID_CWD", em);
                }
                if (!bridge_policy_path_allowed(cwd_buf)) {
                    free(cmd);
                    char em[sizeof cwd_buf * 2 + 128];
                    return send_error(e, NULL, 0, bid, bid_len, "POLICY_DENIED",
                                      bridge_policy_deny_msg(cwd_buf, em, sizeof em));
                }
            }
            // No cwd from agent → fall back to <tmpdir>/todoforai (mirrors edge),
            // so we don't leak whatever pwd the bridge daemon was launched in.
            const char *spawn_cwd = has_cwd ? cwd_buf
                                  : bridge_policy_default_cwd() ? bridge_policy_default_cwd()
                                  : resolve_default_cwd();
            if (detached) {
                int rc = bridge_pty_spawn_detached(DEFAULT_SHELL, cmd, spawn_cwd);
                int err = errno;
                free(cmd);
                if (rc != 0) {
                    char why[160];
                    snprintf(why, sizeof why, "failed to spawn detached command: %s", strerror(err));
                    return send_error(e, NULL, 0, bid, bid_len, "SPAWN_FAILED", why);
                }
                send_detached_done(e, bid, bid_len);
                return 0;
            }
            // Windows last-resort detection: resolution landing on cmd.exe
            // means no POSIX shell yet (busybox provisioning pending/failed).
            // RUN proceeds in cmd-dialect (see session_t.cmd_mode) so the
            // agent can still act — e.g. install Git Bash itself.
            s->cmd_mode = 0;
#ifdef _WIN32
            s->cmd_mode = bridge_pty_is_cmd(bridge_pty_resolve_shell(DEFAULT_SHELL));
#endif
            // Pre-warmed shell (pty_pool.h): already spawned + init'd at its
            // prompt; the wrapper below gets a `cd` prefix instead. cmd.exe
            // never adopts (different init dialect).
            adopted = !s->cmd_mode && pty_pool_take(&s->pty);
            if (!adopted && bridge_pty_spawn(&s->pty, DEFAULT_SHELL, spawn_cwd, /*no_echo=*/1) != 0) {
                // OS pty/fd limits (macOS kern.tty.ptmx_max, RLIMIT_NOFILE)
                // can be exhausted below our own session cap, so report both
                // the reason and the tracked session count — a bare "failed to
                // spawn PTY" can't tell the two apart.
                int err = errno;
                int live = 0;
                for (int j = 0; j < g_max_sessions; j++) live += e->sessions[j].active;
                char why[160];
                snprintf(why, sizeof why, "failed to spawn PTY: %s (%d/%d sessions live)",
                         strerror(err), live, g_max_sessions);
                free(cmd);
                return send_error(e, NULL, 0, bid, bid_len, "SPAWN_FAILED", why);
            }
            // Best-effort echo/prompt suppression (see draining_begin in
            // session_t). Written immediately; the RUN wrapper below queues
            // right behind it — the shell executes lines sequentially, so no
            // extra round-trip latency. Shells that ignore it (busybox-w32,
            // cmd) are still covered by the per-step begin drain.
            if (!adopted) {
                char init_line[BRIDGE_PTY_INIT_CAP];
                size_t in_n = s->cmd_mode
                    ? build_init_line_cmd(init_line, sizeof init_line)
                    : build_init_line(init_line, sizeof init_line);
                if (in_n > 0 && bridge_pty_write_all(&s->pty, init_line, in_n) != 0) {
                    // Write failure may be PARTIAL: the shell holds an unknown
                    // prefix of the init line, and the RUN wrapper would be
                    // appended to that corrupted line. RUN_STARTED hasn't been
                    // sent yet, so a plain ERROR is race-free — abort cleanly.
                    fprintf(stderr, "init-line PTY write failed (%s) — aborting spawn\n", strerror(errno));
                    bridge_pty_close(&s->pty);
                    free(cmd);
                    return send_error(e, NULL, 0, bid, bid_len, "PTY_WRITE_FAILED",
                                      "shell spawned but not accepting input (starved/OOM-killed?)");
                }
            }
            gen_uuid_v4(s->session_id);
            snprintf(s->cwd, sizeof s->cwd, "%s", spawn_cwd);
            // Slots are recycled: drop anything a previous session left queued
            // so it can't be shipped under this session's id.
            s->obuf_len = 0;
            s->obuf_since_ms = 0;
            // ConPTY: the previous occupant's last read may have ended
            // mid-escape (e.g. `\e[?200|4h`), leaving the stripper in
            // VT_CSI_*/VT_OSC — it would then swallow this shell's bytes up
            // to the next final byte/BEL, sentinel included.
            memset(&s->vt, 0, sizeof s->vt);
            s->active = 1;
            s->state = SESS_IDLE;
            s->tail_len = 0;
            s->todo_id_len = 0;
            s->todo_id[0] = '\0';
            s->agent_settings_id_len = 0;
            s->agent_settings_id[0] = '\0';
            s->model_id_len = 0;
            s->model_id[0] = '\0';
            s->frontend_id_len = 0;
            s->frontend_id[0] = '\0';
            s->frontend_kind_len = 0;
            s->frontend_kind[0] = '\0';
            s->group_tag_len = 0;
            s->group_tag[0] = '\0';
            s->project_id_len = 0;
            s->project_id[0] = '\0';
            s->last_active_ms = monotonic_ms();
            s->one_shot = 1;
            s->local = e->local_now;
            created = 1;
            fprintf(stderr, "PTY %s %s (run, one-shot)\n", adopted ? "adopted" : "spawned", s->session_id);
        } else {
            if (!is_valid_uuid(sid, sid_len)) { free(cmd); return send_error(e, NULL, 0, bid, bid_len, "INVALID_SESSION_ID", "sessionId must be a UUID"); }
            s = find_session(e, sid, sid_len);
            if (!s) { free(cmd); return send_error(e, sid, sid_len, bid, bid_len, "SESSION_NOT_FOUND", "no session for sessionId"); }
            if (s->state == SESS_RUNNING) { free(cmd); return send_error(e, sid, sid_len, bid, bid_len, "SESSION_BUSY", "session already running a step"); }
            fprintf(stderr, "PTY resumed %s (run, state=%d)\n", s->session_id, s->state);
        }

        // Helper: on a fatal error after the new session was spawned, free
        // the slot so it doesn't leak. No-op for resumed sessions and for
        // already-closed slots (e.g. run_finish() already tore down a
        // one-shot on its way out).
        #define RUN_FAIL_CLEANUP() do { \
            unstage_wrapper_file(s); \
            if (created && s->active) { bridge_pty_close(&s->pty); s->active = 0; s->state = SESS_IDLE; } \
        } while (0)

        // Per-RUN ids, all sharing blockId's charset so they can be
        // interpolated raw into the wrapper with %s. Parsed and validated
        // into locals FIRST: a later field failing validation must not leave
        // an earlier one committed to the session.
        //
        // Absent ⇒ present=0 (keep the session's value); explicit "" ⇒
        // present with len 0 (clear it).
        struct run_id { const char *p; size_t len; int present; };
        struct run_id todo = {0}, agent = {0}, model = {0}, fid = {0}, fkind = {0}, grp = {0},
                      proj = {0}, cmsg = {0}, cblk = {0};

        #define RUN_ID(dst, key, code, what) do { \
            (dst).present = json_get_str(msg, msg_len, key, &(dst).p, &(dst).len); \
            if ((dst).present && (dst).len > 0 && !is_valid_id((dst).p, (dst).len)) { \
                free(cmd); RUN_FAIL_CLEANUP(); \
                return send_error(e, NULL, 0, bid, bid_len, code, \
                                  what " must be 1-64 chars of [A-Za-z0-9_.-]"); \
            } \
        } while (0)

        RUN_ID(todo,  "todoId",          "INVALID_TODO_ID",       "todoId");
        RUN_ID(agent, "agentSettingsId", "INVALID_AGENT_ID",      "agentSettingsId");
        model.present = json_get_str(msg, msg_len, "modelId", &model.p, &model.len);
        if (model.present && model.len > 0 && !is_valid_model_id(model.p, model.len)) {
            free(cmd); RUN_FAIL_CLEANUP();
            return send_error(e, NULL, 0, bid, bid_len, "INVALID_MODEL_ID",
                              "modelId must be 1-128 chars of [A-Za-z0-9_.:/-]");
        }
        RUN_ID(fid,   "frontendId",      "INVALID_FRONTEND_ID",   "frontendId");
        RUN_ID(fkind, "frontendKind",    "INVALID_FRONTEND_KIND", "frontendKind");
        RUN_ID(grp,   "groupTag",        "INVALID_GROUP_ID",      "groupTag");
        RUN_ID(proj,  "projectId",       "INVALID_PROJECT_ID",    "projectId");
        RUN_ID(cmsg,  "chatMessageId",   "INVALID_MESSAGE_ID",    "chatMessageId");
        RUN_ID(cblk,  "chatBlockId",     "INVALID_CHAT_BLOCK_ID", "chatBlockId");
        #undef RUN_ID

        // Timezone is per-RUN metadata, not session state. Validate before
        // any ids are committed; this restricted alphabet is shell-safe.
        const char *tz = NULL; size_t tz_len = 0;
        int tz_present = json_get_str(msg, msg_len, "timeZone", &tz, &tz_len);
        if (tz_present) {
            int valid = tz_len <= 128;
            for (size_t i = 0; valid && i < tz_len; i++) {
                unsigned char c = (unsigned char)tz[i];
                valid = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '/' || c == '_' ||
                        c == '-' || c == '+' || c == '.' || c == ':';
            }
            if (!valid) {
                free(cmd); RUN_FAIL_CLEANUP();
                return send_error(e, NULL, 0, bid, bid_len, "INVALID_TIMEZONE",
                                  "timeZone must be at most 128 shell-safe IANA timezone characters");
            }
        }
        char tz_env[192] = "";
        if (tz_present && tz_len)
            snprintf(tz_env, sizeof tz_env, "; export TODOFORAI_TIMEZONE=%.*s", (int)tz_len, tz);
        else if (tz_present)
            snprintf(tz_env, sizeof tz_env, "; unset TODOFORAI_TIMEZONE");

        // Validation done — commit the session-scoped ids. Exported so a
        // tfa-* / todoforai-cli child inherits the calling TODO's identity.
        #define RUN_ID_COMMIT(src, field) do { \
            if ((src).present) { \
                memcpy(s->field, (src).p, (src).len); \
                s->field[(src).len] = '\0'; \
                s->field##_len = (src).len; \
            } \
        } while (0)

        RUN_ID_COMMIT(todo,  todo_id);
        RUN_ID_COMMIT(agent, agent_settings_id);
        RUN_ID_COMMIT(model, model_id);
        RUN_ID_COMMIT(fid,   frontend_id);
        RUN_ID_COMMIT(fkind, frontend_kind);
        RUN_ID_COMMIT(grp,   group_tag);
        RUN_ID_COMMIT(proj,  project_id);
        #undef RUN_ID_COMMIT

        // The chat message + bash block this step renders into (tfa-* sub-todo
        // linking). Unlike the ids above these are NOT session state: they
        // identify ONE chat block, so a later step on the same persistent PTY
        // must never inherit them. Kept as locals and always emitted as
        // export-or-unset below.
        //
        // Both or neither: a half-set pair links nothing, and exporting one
        // half would pair a fresh id with a stale one in the shell.
        char chat_message_id[BLOCK_ID_CAP + 1] = "";
        char chat_block_id[BLOCK_ID_CAP + 1] = "";
        if (cmsg.len > 0 && cblk.len > 0) {
            memcpy(chat_message_id, cmsg.p, cmsg.len); chat_message_id[cmsg.len] = '\0';
            memcpy(chat_block_id,   cblk.p, cblk.len); chat_block_id[cblk.len]   = '\0';
        }

        // Stash per-step routing on the session.
        size_t bn = bid_len < BLOCK_ID_CAP ? bid_len : BLOCK_ID_CAP;
        memcpy(s->run_block_id, bid, bn);
        s->run_block_id[bn] = '\0';
        s->run_block_id_len = bn;

        s->sentinel_len = gen_sentinel(s->sentinel, sizeof(s->sentinel));
        // Arm the per-step begin drain: everything the shell emits before the
        // wrapper's begin marker (prompt, echoed wrapper incl. the API token,
        // leftover noise from a previous step) is dropped.
        s->begin_len = gen_begin_sentinel(s->begin_sentinel, sizeof(s->begin_sentinel));
        s->draining_begin = s->begin_len > 0;
        s->begin_dropped = 0;
        long timeout_ms_raw = 0;
        json_get_long(msg, msg_len, "timeoutMs", &timeout_ms_raw);
        int64_t timeout_ms = (int64_t)timeout_ms_raw;
        // Cap to ~1 year so monotonic_ms() + timeout can't overflow int64_t.
        if (timeout_ms > 365LL * 24 * 60 * 60 * 1000) timeout_ms = 365LL * 24 * 60 * 60 * 1000;
        s->deadline_ms = timeout_ms > 0 ? monotonic_ms() + timeout_ms : 0;

        if (e->local_token) strcpy(s->run_token, e->local_token);
        else owner_run_token(s->run_token, cmd, msg, msg_len);
        // Resolve this RUN's output policy from `output` (safe|wide|full|raw).
        // Absent ⇒ "safe". The bridge owns head/tail cut + line cap from here;
        // the backend just concatenates the OUTPUT frames we emit.
        const char *omode = NULL; size_t omode_len = 0;
        json_get_str(msg, msg_len, "output", &omode, &omode_len);
        ob_resolve(&s->ob, omode, omode_len);
        // Trailing `| tail -N` → bridge-side cut (see strip_trailing_tail).
        // cmd.exe has no tail; leave that dialect alone.
        // Background-capable runs keep the pipeline literal: the task file
        // must hold what the command itself prints. A signed command runs as signed.
        if (!s->cmd_mode && json_get_type(msg, msg_len, "order") == JT_NONE && !bg_now && !bg_park && ob_tail_strip_ok(&s->ob)) {
            size_t plen = 0;
            long tl = strip_trailing_tail(cmd, cmd_len, &plen);
            if (tl > 0) { cmd_len = plen; ob_set_tail_lines(&s->ob, tl); }
        }

        // The tfa-surface target is per-RUN state, and a persistent PTY keeps
        // whatever a previous run exported — so this is a statement of its own
        // that always runs: export the current target, or unset a stale one.
        char fenv[2 * (BLOCK_ID_CAP + 1) + 96];
        if (s->frontend_id[0]) {
            if (s->frontend_kind[0])
                snprintf(fenv, sizeof fenv, "; export TODOFORAI_FRONTEND_ID=%s TODOFORAI_FRONTEND_KIND=%s",
                         s->frontend_id, s->frontend_kind);
            else
                snprintf(fenv, sizeof fenv, "; export TODOFORAI_FRONTEND_ID=%s; unset TODOFORAI_FRONTEND_KIND",
                         s->frontend_id);
        } else {
            snprintf(fenv, sizeof fenv, "; unset TODOFORAI_FRONTEND_ID TODOFORAI_FRONTEND_KIND");
        }

        // Same reasoning for the chat message/block pair: always a statement of
        // its own, so a persistent PTY can't leak the previous step's block into
        // a tfa-* child that would then link its sub-todo to the wrong block.
        char cenv[2 * (BLOCK_ID_CAP + 1) + 96];
        if (chat_message_id[0])
            snprintf(cenv, sizeof cenv, "; export TODOFORAI_MESSAGE_ID=%s TODOFORAI_BLOCK_ID=%s",
                     chat_message_id, chat_block_id);
        else
            snprintf(cenv, sizeof cenv, "; unset TODOFORAI_MESSAGE_ID TODOFORAI_BLOCK_ID");

        // Session ids as ` KEY=value` export fragments, skipped when unset.
        // All are is_valid_id-validated, so they interpolate raw. Built once
        // and shared by both wrapper branches below. TODOFORAI_TODO_ID doubles
        // as the per-todo agent-browser session so parallel todos get isolated
        // sockets. Unlike fenv/cenv these keep the old "absent ⇒ leave whatever
        // the persistent shell has" behaviour.
        char idenv[5 * (BLOCK_ID_CAP + 48) + MODEL_ID_CAP + 256 + sizeof e->api_url];
        char bridge_port[8] = "";
        if (e->shell.port) snprintf(bridge_port, sizeof bridge_port, "%u", (unsigned)e->shell.port);
        char cdpl_port[8] = "";
        if (e->identity_fd != WS_INVALID_FD) snprintf(cdpl_port, sizeof cdpl_port, "%u", (unsigned)e->identity_port);
        {
            size_t n = 0;
            #define ID_APPEND(key, val) do { \
                if ((val)[0]) { \
                    int r = snprintf(idenv + n, sizeof idenv - n, " %s=%s", (key), (val)); \
                    if (r < 0 || (size_t)r >= sizeof idenv - n) { free(cmd); RUN_FAIL_CLEANUP(); \
                        return send_error(e, NULL, 0, bid, bid_len, "INTERNAL", "id env too large"); } \
                    n += (size_t)r; \
                } \
            } while (0)
            idenv[0] = '\0';
            ID_APPEND("TODOFORAI_GROUP_ID", s->group_tag);
            ID_APPEND("TODOFORAI_PROJECT_ID", s->project_id);
            ID_APPEND("TODOFORAI_TODO_ID", s->todo_id);
            ID_APPEND("TODOFORAI_MODEL_ID", s->model_id);
            ID_APPEND("AGENT_BROWSER_SESSION", s->todo_id);
            // tfa-cat / __live reach THIS daemon's shell relay (shell_relay.h).
            ID_APPEND("TODOFORAI_BRIDGE_PORT", bridge_port);
            // agent-browser guard: try the loopback CDP path here (cdp_local.h).
            ID_APPEND("TODOFORAI_CDP_LOCAL_PORT", cdpl_port);
            // Tell child CLIs (tfa-cli, todoforai-bridge whoami, @shared/credentials)
            // which device and credential profile this bridge runs as so multi-profile
            // machines never fall back to the default profile in credentials.json.
            // TODOFORAI_API_URL scopes both (and the env token) to this backend,
            // so a child targeting another backend ignores them.
            ID_APPEND("TODOFORAI_API_URL", e->api_url);
            if (!e->mayfly) {
                if (e->device_id && is_valid_id(e->device_id, strlen(e->device_id)))
                    ID_APPEND("TODOFORAI_DEVICE_ID", e->device_id);
                const char *pf = login_get_profile();
                if (pf && pf[0] && strcmp(pf, "default") != 0) ID_APPEND("TODOFORAI_PROFILE", pf);
            }
            #undef ID_APPEND
        }

        // Wrap cmd in a brace group to capture $? and emit the per-step
        // sentinel. Assumes syntactically complete shell input; background
        // jobs (cmd &) make the sentinel fire at *launch*. Prefix `export`
        // when a device session token is set so tfa-* CLIs authenticate
        // without a real API key. Token (`dst_` + 64 hex), agent id, and
        // api_url are all validated charset-safe.
        // Adopted pool shell: it sits in the default cwd, so `cd` first.
        // cwd was stat-validated above; a vanish in between makes `exit 1`
        // kill the shell → reap → STEP_DONE code≠0.
        char cdpre[sizeof s->cwd * 4 + 32];
        cdpre[0] = '\0';
        char dshim[26 * 1024 * 4 + 2048];  // g_self ≤ 1023 (≤26×), each ' may become '\''
        dshim[0] = '\0';
        {
            const char *self = bridge_jobs_self_path();
#ifndef _WIN32
            // g_self may be the magic "/proc/self/exe" link — inside the RUN
            // shell that names the SHELL, not us. Shims need the real file; a
            // " (deleted)" suffix (upgraded in place) means the new build now
            // sits at that path, which still speaks __adb/__live.
            char real[1024];
            if (self && strcmp(self, "/proc/self/exe") == 0) {
                ssize_t rn = readlink(self, real, sizeof real - 1);
                if (rn > 0) {
                    real[rn] = '\0';
                    const char *del = " (deleted)";
                    size_t dl = strlen(del);
                    if ((size_t)rn > dl && strcmp(real + rn - dl, del) == 0) real[rn - dl] = '\0';
                    self = real;
                } else self = NULL;
            }
#endif
            if (self && *self) {
                char q[1024 * 4]; size_t qn = 0;
                for (const char *c = self; *c && qn + 5 < sizeof q; c++) {
                    if (*c == '\'') { memcpy(q + qn, "'\\''", 4); qn += 4; }
                    else q[qn++] = *c;
                }
                q[qn] = '\0';
#ifdef _WIN32
                int dn = snprintf(dshim, sizeof dshim, DETACH_SHIM_FMT, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q, q);  // one per %s (DETACH + ADB + TAIL)
#else
                int dn = snprintf(dshim, sizeof dshim, TAIL_SHIM_FMT, q);
#endif
                if (dn < 0 || (size_t)dn >= sizeof dshim) dshim[0] = '\0';
            }
        }
        if (adopted && !pty_pool_cd_prefix(s->cwd, cdpre, sizeof cdpre)) {
            free(cmd); RUN_FAIL_CLEANUP();
            return send_error(e, NULL, 0, bid, bid_len, "INTERNAL", "cwd too long");
        }
        // The command runs from its staged file (see RUN staging). Windows
        // only: a temp dir that can't be used falls back to the raw command
        // inside a typed wrapper (slow, but MSYS reads it unmangled).
        char body_buf[RUN_PATH_CAP + 16];
        const char *body = body_buf;
        int sn_cmd = s->cmd_mode ? -1 : stage_run_cmd(s, cmd, cmd_len, body_buf, sizeof body_buf);
        size_t body_len = sn_cmd > 0 ? (size_t)sn_cmd : 0;
        if (sn_cmd < 0) {
#ifdef _WIN32
            body = cmd; body_len = cmd_len;   // also cmd.exe: its own wrapper
#else
            int err = errno;
            if (!staging_full(err) || cmd_len > RECOVERY_CMD_MAX || memchr(cmd, 0, cmd_len)) {
                free(cmd); RUN_FAIL_CLEANUP();
                char m[200];
                snprintf(m, sizeof m, "could not stage the command in /tmp/todoforai-%lu (%s)%s",
                         (unsigned long)getuid(), strerror(err),
                         staging_full(err) ? "; use a recovery command of at most 4096 bytes" : "");
                return send_error(e, NULL, 0, bid, bid_len, "STAGE_FAILED", m);
            }
            // Evaluate in the step subshell. Unlike a sourced script, eval
            // need not support top-level return; use exit for recovery.
            char *quoted = malloc(4 * cmd_len + 16);
            if (!quoted) { free(cmd); RUN_FAIL_CLEANUP(); return send_error(e, NULL, 0, bid, bid_len, "OOM", "out of memory"); }
            char *q = quoted;
            memcpy(q, "eval ' ", 7); q += 7;
            for (size_t i = 0; i < cmd_len; i++) {
                if (cmd[i] == '\'') { memcpy(q, "'\\''", 4); q += 4; }
                else *q++ = cmd[i];
            }
            *q++ = '\''; *q = 0;
            free(cmd);
            body = cmd = quoted;
            body_len = (size_t)(q - quoted);
#endif
        }
#define RUN_BODY_FMT "( %.*s\n)"
        size_t wrapped_cap = body_len + s->sentinel_len + s->begin_len
                             + sizeof(e->subagent_token) + sizeof(s->agent_settings_id)
                             + sizeof(idenv) + sizeof(e->api_url)
                             + sizeof(fenv) + sizeof(cenv) + sizeof(tz_env) + strlen(cdpre) + strlen(dshim) + 384;
        char *wrapped = malloc(wrapped_cap);
        if (!wrapped) { free(cmd); RUN_FAIL_CLEANUP(); return send_error(e, NULL, 0, bid, bid_len, "OOM", "out of memory"); }
        int wn;
        if (s->cmd_mode) {
            // cmd.exe dialect. Two separate lines: %ERRORLEVEL% expands at
            // PARSE time, so it must sit on its own line to see the command's
            // exit code. The echoed input line carries a caret-split sentinel
            // (`__BRIDGE_^STEP_…`) so only the echo's real output matches the
            // scan. Env exports (TODOFORAI_*, PAGER) are skipped: cmd `set`
            // semantics differ and the tfa-* tools don't work here anyway.
            wn = snprintf(wrapped, wrapped_cap,
                "echo __BRIDGE_^%s\r\n%.*s\r\necho __BRIDGE_^%s:%%ERRORLEVEL%%:\r\n",
                s->begin_sentinel + 9 /* skip "__BRIDGE_" */,
                (int)cmd_len, cmd, s->sentinel + 9);
        } else if (s->run_token[0] || e->subagent_token[0]) {
            wn = snprintf(wrapped, wrapped_cap,
                "%sprintf '\\n__BRIDGE_''%s\\n'; "
                "export TODOFORAI_API_TOKEN=%s TODOFORAI_API_URL=%s%s%s%s%s%s%s; " SUDO_ASKPASS_FN "%strap : INT; " RUN_BODY_FMT "; __RC=$?; printf '\\n%s:%%d:\\n' \"$__RC\"\n",
                cdpre,
                s->begin_sentinel + 9 /* skip "__BRIDGE_" */,
                s->run_token[0] ? s->run_token : e->subagent_token, e->api_url,
                s->agent_settings_id[0] ? " TODOFORAI_AGENT_SETTINGS_ID=" : "",
                s->agent_settings_id[0] ? s->agent_settings_id : "",
                idenv,
                fenv, cenv, tz_env, dshim,
                (int)body_len, body, s->sentinel);
        } else {
            wn = snprintf(wrapped, wrapped_cap,
                // idenv is ` KEY=val` fragments and may be empty, so `export`
                // is emitted only when there is something to export; fenv/cenv
                // are full `; export …` / `; unset …` statements.
                "%sprintf '\\n__BRIDGE_''%s\\n'%s%s%s%s%s; "
                SUDO_ASKPASS_FN "%strap : INT; " RUN_BODY_FMT "; __RC=$?; printf '\\n%s:%%d:\\n' \"$__RC\"\n",
                cdpre,
                s->begin_sentinel + 9 /* skip "__BRIDGE_" */,
                idenv[0] ? "; export" : "", idenv,
                fenv, cenv, tz_env, dshim,
                (int)body_len, body, s->sentinel);
        }
        free(cmd);
        if (wn <= 0 || (size_t)wn >= wrapped_cap) {
            free(wrapped);
            RUN_FAIL_CLEANUP();
            return send_error(e, NULL, 0, bid, bid_len, "INTERNAL", "wrapper too large");
        }

        int no_input_val = 0;
        s->no_input = json_get_bool(msg, msg_len, "noInput", &no_input_val) && no_input_val;

        s->state = SESS_RUNNING;
        s->tail_len = 0;
        s->otail_len = 0;
        s->last_active_ms = monotonic_ms();
        s->last_pause_poll_ms = s->last_active_ms;
        s->pause_consec_ticks = 0;
        s->parked = 0;
        s->bg = 0;
        s->bg_on_park = bg_now || bg_park;
        s->bg_awaiting = 0;
        s->bg_killed = 0;
        s->bg_kill_at_ms = 0;
        s->bg_started_wall = bg_wall_ms();
        // Validated pair (both or neither), per RUN — a persistent PTY must not
        // carry a previous step's block into this task's frames.
        memcpy(s->bg_chat_msg, chat_message_id, sizeof s->bg_chat_msg);
        memcpy(s->bg_chat_blk, chat_block_id, sizeof s->bg_chat_blk);
        s->bg_started_mono = s->last_active_ms;

        send_run_started(e, s, created);

        // Type one `. '<base>.sh'` line (see RUN staging). cmd.exe has no
        // `.` and gets the wrapper typed; so does a Windows step whose
        // command could not be staged.
        const char *deliver = wrapped;
        size_t deliver_len = (size_t)wn;
        char srcline[RUN_PATH_CAP + 16];
        int sn = s->wrapper_path[0] ? stage_run_wrapper(s, wrapped, (size_t)wn, srcline, sizeof srcline) : 0;
        if (sn > 0) {
            deliver = srcline; deliver_len = (size_t)sn;
        }
#ifndef _WIN32
        else if (sn == 0 || staging_full(errno)) {
            // If only the .sh write failed, the .cmd is still valid. Keep it
            // until run_finish. No bytes have gone to the PTY yet, no replay.
            char *line = recovery_line(wrapped, (size_t)wn);
            if (line) {
                free(wrapped);
                deliver = wrapped = line;
                deliver_len = strlen(line);
                sn = 0;
            } else { sn = -1; errno = ENOSPC; }
        }
#endif
        if (sn < 0) {
            int err = errno;
            free(wrapped);
            char m[160];
            snprintf(m, sizeof m, "bridge: could not stage the RUN wrapper (%s)\n", strerror(err));
            send_output_bytes(e, s, (const uint8_t *)m, strlen(m));
            send_step_done(e, s, /*has_code=*/1, 126, /*timedOut=*/0);
            run_finish(s);
            return 0;
        }
        // A previous command may have left the tty raw (`stty -icanon`). Fix
        // it before the shell reads the line, so a stdin reader enters read()
        // canonical and ^D releases it (Linux latches the mode at read()
        // entry). Safe now: the typed line is far below MAX_CANON.
        (void)bridge_pty_set_canon(&s->pty, 1);
        if (bridge_pty_write_all(&s->pty, deliver, deliver_len) != 0) {
            int werr = errno;
            free(wrapped);
            // STEP_DONE is the terminal response (RUN_STARTED was already sent);
            // a separate ERROR frame would race against the resolved promise.
            // Instead surface the failure IN-BAND: queue the error text as
            // OUTPUT (flushed by send_step_done before the terminal frame) and
            // report exit code 126, so the agent sees a real failure instead
            // of a silent "(no output)" success. Typical cause: the shell
            // child stopped draining the PTY (starved/OOM-killed on tiny VMs)
            // → write_all times out (ETIMEDOUT).
            fprintf(stderr, "PTY_WRITE_FAILED for session %s (%s)\n",
                    s->session_id, strerror(werr));
            char em[192];
            int en = snprintf(em, sizeof em,
                "bridge: failed to deliver command to shell (%s) — shell not "
                "reading its PTY (dead/starved/OOM-killed?); session closed, retry may spawn a fresh shell\n",
                strerror(werr));
            if (en > 0) {
                // snprintf returns the WOULD-BE length on truncation; clamp.
                size_t em_len = (size_t)en < sizeof em ? (size_t)en : sizeof em - 1;
                send_output_bytes(e, s, (const uint8_t *)em, em_len);
            }
            send_step_done(e, s, /*has_code=*/1, 126, /*timedOut=*/0);
            // The write may have been PARTIAL: the shell holds an unknown
            // prefix of the wrapper and could execute it (or emit stray
            // output) later. The session is unusable either way — force
            // teardown for persistent sessions too, so run_finish closes the
            // PTY unconditionally and a retry spawns a fresh shell.
            s->one_shot = 1;
            run_finish(s);
            return 0;
        }
        // Stamp AFTER write_all returns: the bridge is single-threaded so the
        // probe couldn't have run during the write — only post-write ldisc
        // drain (≤4KB) needs the grace window.
        s->last_input_ms = monotonic_ms();
        free(wrapped);
        if (bg_now && bg_handoff(e, s, "requested", 0) != 0) {
            static const char note[] = "bridge: could not start a background task (task files not writable); running in the foreground\n";
            send_output_bytes(e, s, (const uint8_t *)note, sizeof note - 1);
        }
        #undef RUN_FAIL_CLEANUP

    } else if (IS("subagent_token")) {
        // Server pushes a short-lived bearer token (dst_…) right after auth.
        // Bridge stashes it on edge_t and exports it as TODOFORAI_API_TOKEN
        // into every PTY's wrapper env (see RUN handler). Per-PTY
        // agentSettingsId travels separately on each RUN message.
        // Refresh = reconnect.
        const char *t = NULL; size_t tlen = 0;
        if (json_get_str(msg, msg_len, "token", &t, &tlen) && tlen > 0 && tlen < sizeof e->subagent_token) {
            memcpy(e->subagent_token, t, tlen);
            e->subagent_token[tlen] = '\0';
            fprintf(stderr, "device session token received (%zu bytes)\n", tlen);
            // Persist as `apiToken` so CLIs invoked outside a bridge-spawned
            // PTY (no TODOFORAI_API_TOKEN in env) can still auth. Refreshed
            // on every reconnect; TTL ~24h matches backend session TTL.
            // NEVER in mayfly mode: the session is ephemeral, and writing a
            // dst_ token into credentials.json pollutes the host CLI's key
            // resolution (the stored token outranks the env API key but is
            // rejected on /api/v1 — the exact failure --isolated had).
            if (!e->mayfly) {
                login_credentials_t upd;
                memset(&upd, 0, sizeof upd);
                if (tlen < sizeof upd.api_token) {
                    memcpy(upd.api_token, t, tlen);
                    upd.api_token[tlen] = '\0';
                    (void)login_save_credentials(&upd);
                }
            }
        } else {
            // Bad/oversized token: clear so we don't leak a partial value into env.
            e->subagent_token[0] = '\0';
            fprintf(stderr, "subagent_token: missing or invalid 'token' field; ignoring\n");
        }

        // The backend rides the token push (on connect, then every 12h) with
        // the version it wants us on. That makes rollout a server-side dial —
        // no polling, no GitHub rate limits — and gives an always-on bridge a
        // second chance at an update it deferred while busy.
        char latest[64]; size_t latest_len = 0;
        if (json_get_str_decoded(msg, msg_len, "latestBridge", latest, sizeof latest, &latest_len)
            && bridge_update_wanted(latest) && !e->update_pending) {
            fprintf(stderr, "update: %s available (running %s) — will install once idle\n",
                    latest, BRIDGE_VERSION);
            e->update_pending = 1;
        }

    } else if (IS("cdp_local_result")) {
        char id[33], rid[129], th[41]; size_t len;
        if (json_get_str_decoded(msg, msg_len, "requestId", id, sizeof id, &len)) {
            int ok = json_get_str_decoded(msg, msg_len, "resourceId", rid, sizeof rid, &len) &&
                     json_get_str_decoded(msg, msg_len, "tokenHash", th, sizeof th, &len);
            cdp_local_result(id, ok ? rid : NULL, ok ? th : NULL);
        }
    } else if (IS("ping")) {
        // App-level keepalive over the Noise channel. The backend can't trust
        // WS-layer PONG delivery (its `ws` lib may drop pong events on long-idle
        // sockets), so it probes liveness with an encrypted `ping` and treats
        // our decrypted `pong` (any inbound frame, really) as proof of life.
        // Echo optional `requestId` so the backend can correlate if it wants.
        const char *rid = NULL; size_t rid_len = 0;
        json_get_str(msg, msg_len, "requestId", &rid, &rid_len);
        char buf[128]; size_t u = 0;
        if (json_emit_raw(buf, sizeof buf, &u, "{", 1) == 0 &&
            jfield_str(buf, sizeof buf, &u, "type", "pong", -1, 0) == 0 &&
            (!rid || jfield_str(buf, sizeof buf, &u, "requestId", rid, (long)rid_len, 1) == 0) &&
            json_emit_raw(buf, sizeof buf, &u, "}", 1) == 0)
            send_json(e, buf, u);

    } else if (IS("input")) {
        // Forward raw stdin bytes — used to resume a RUN awaiting input. The bridge
        // doesn't track which RUN consumes the bytes; the PTY/kernel/shell do.
        // Optional `requestId` is echoed via ACK on success or ERROR on failure
        // so the caller can correlate (e.g. "session already died").
        const char *rid = NULL; size_t rid_len = 0;
        int has_rid = json_get_str(msg, msg_len, "requestId", &rid, &rid_len)
                      && rid_len > 0 && is_valid_id(rid, rid_len);

        const char *sid = NULL; size_t sid_len = 0;
        if (!json_get_str(msg, msg_len, "sessionId", &sid, &sid_len))
            return has_rid ? send_req_error(e, NULL, 0, rid, rid_len, "MISSING_SESSION_ID", "input requires sessionId")
                           : send_error(e, NULL, 0, NULL, 0, "MISSING_SESSION_ID", "input requires sessionId");
        if (!is_valid_uuid(sid, sid_len))
            return has_rid ? send_req_error(e, NULL, 0, rid, rid_len, "INVALID_SESSION_ID", "sessionId must be a UUID")
                           : send_error(e, NULL, 0, NULL, 0, "INVALID_SESSION_ID", "sessionId must be a UUID");
        session_t *s = find_session(e, sid, sid_len);
        if (!s)
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "SESSION_NOT_FOUND", "no session for sessionId")
                           : send_error(e, sid, sid_len, NULL, 0, "SESSION_NOT_FOUND", "no session for sessionId");

        const char *b64 = NULL; size_t b64_len = 0;
        if (!json_get_str(msg, msg_len, "data", &b64, &b64_len))
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "MISSING_DATA", "input requires data")
                           : send_error(e, sid, sid_len, NULL, 0, "MISSING_DATA", "input requires data");
        if (b64_len / 4 * 3 > BUF_SIZE)
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "INPUT_TOO_LARGE", "input exceeds 4096 bytes")
                           : send_error(e, sid, sid_len, NULL, 0, "INPUT_TOO_LARGE", "input exceeds 4096 bytes");

        char decoded[BUF_SIZE + 4];
        size_t dec_len = b64_decode(b64, b64_len, decoded, sizeof(decoded));
        if (dec_len == 0 && b64_len > 0)
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "INVALID_BASE64", "data is not valid base64")
                           : send_error(e, sid, sid_len, NULL, 0, "INVALID_BASE64", "data is not valid base64");

        // Size only: typed input may be a password, and echo is off on every RUN.
        if (dec_len > 0) {
            char what[96]; int wn = snprintf(what, sizeof what, "%zu bytes to session %s", dec_len, s->session_id);
            cmdlog("input", msg, msg_len, what, (size_t)wn);
        }
        // Empty data = peek: nothing is written, the step is only re-armed.
        if (dec_len > 0 && bridge_pty_write_input(&s->pty, decoded, dec_len) != 0) {
            fprintf(stderr, "PTY write error\n");
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "PTY_WRITE_FAILED", "PTY write failed; session may have died")
                           : send_error(e, sid, sid_len, NULL, 0, "PTY_WRITE_FAILED", "PTY write failed; session may have died");
        }
        s->last_active_ms = monotonic_ms();
        // Stamp AFTER write_all (see RUN handler comment above).
        s->last_input_ms = s->last_active_ms;
        // A waiting task: typed input answers it (the probe reports the next
        // question anew); a peek wrote nothing, so the wait stands.
        if (s->bg && s->bg_awaiting) {
            if (dec_len > 0) send_task_state(e, s, 0);
            else s->bg_await_mark_ms = s->last_active_ms;
        }
        // Input consumes the prompt: process leaves n_tty_read on the next
        // tick anyway, but reset the counter eagerly to avoid a stale tick
        // re-confirming on the same blocked-read. The step is live again —
        // the probe may park it anew if it blocks on stdin later.
        s->pause_consec_ticks = 0;
        s->parked = 0;
        // Resume re-arms the deadline (park_step dropped it): without one a
        // step the probe can't see (container kernels, see the deadline loop)
        // would go silent forever instead of parking again with its output.
        long resume_raw = 0;
        if (s->state == SESS_RUNNING && !s->bg && json_get_long(msg, msg_len, "timeoutMs", &resume_raw) && resume_raw > 0)
            s->deadline_ms = monotonic_ms() + (int64_t)resume_raw;

        if (has_rid) send_ack(e, rid, rid_len);

    } else if (IS("detach")) {
        // User-initiated detach of a running step: same park path the
        // stdin-blocked probe takes, so the backend/agent see an ordinary
        // STEP_AWAITING_INPUT and resume/kill it by pid as usual.
        const char *rid = NULL; size_t rid_len = 0;
        int has_rid = json_get_str(msg, msg_len, "requestId", &rid, &rid_len)
                      && rid_len > 0 && is_valid_id(rid, rid_len);
        const char *sid = NULL; size_t sid_len = 0;
        if (!json_get_str(msg, msg_len, "sessionId", &sid, &sid_len))
            return has_rid ? send_req_error(e, NULL, 0, rid, rid_len, "MISSING_SESSION_ID", "detach requires sessionId")
                           : send_error(e, NULL, 0, NULL, 0, "MISSING_SESSION_ID", "detach requires sessionId");
        if (!is_valid_uuid(sid, sid_len))
            return has_rid ? send_req_error(e, NULL, 0, rid, rid_len, "INVALID_SESSION_ID", "sessionId must be a UUID")
                           : send_error(e, NULL, 0, NULL, 0, "INVALID_SESSION_ID", "sessionId must be a UUID");
        session_t *s = find_session(e, sid, sid_len);
        if (!s)
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "SESSION_NOT_FOUND", "no session for sessionId")
                           : send_error(e, sid, sid_len, NULL, 0, "SESSION_NOT_FOUND", "no session for sessionId");
        if (s->state != SESS_RUNNING)
            return has_rid ? send_req_error(e, sid, sid_len, rid, rid_len, "NOT_RUNNING", "no step in flight to detach")
                           : send_error(e, sid, sid_len, NULL, 0, "NOT_RUNNING", "no step in flight to detach");
        // Idempotent: an already-parked step (probe or earlier detach) just ACKs.
        if (!s->parked) {
            park_step(e, s, /*password_prompt=*/0, "detach");
        }
        if (has_rid) send_ack(e, rid, rid_len);

    } else if (IS("FUNCTION_CALL_REQUEST_AGENT")) {
        // Payload-wrapped: {"payload":{"requestId","agentId","edgeId","functionName","args"}}
        const char *payload = NULL; size_t payload_len = 0;
        if (!json_get_obj(msg, msg_len, "payload", &payload, &payload_len))
            return send_error(e, NULL, 0, NULL, 0, "MISSING_PAYLOAD",
                              "FUNCTION_CALL_REQUEST_AGENT requires payload object");

        const char *req = NULL; size_t req_len = 0;
        if (!json_get_str(payload, payload_len, "requestId", &req, &req_len) || req_len == 0)
            return send_error(e, NULL, 0, NULL, 0, "MISSING_REQUEST_ID",
                              "FUNCTION_CALL_REQUEST_AGENT requires requestId");

        const char *aid = NULL; size_t aid_len = 0;
        json_get_str(payload, payload_len, "agentId", &aid, &aid_len);
        const char *eid = NULL; size_t eid_len = 0;
        json_get_str(payload, payload_len, "edgeId", &eid, &eid_len);

        const char *fn = NULL; size_t fn_len = 0;
        if (!json_get_str(payload, payload_len, "functionName", &fn, &fn_len))
            return send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                            "FUNCTION_CALL_REQUEST_AGENT requires functionName");

        const char *args = NULL; size_t args_len = 0;
        json_get_obj(payload, payload_len, "args", &args, &args_len);

        const char *target = NULL; size_t target_len = 0;
        if (args && json_get_str(args, args_len, "path", &target, &target_len)) {   // file read / write / grant
            char kind[32] = "call";   // "call:" keeps a function named "run" from posing as a command
            if (is_valid_id(fn, fn_len)) snprintf(kind, sizeof kind, "call:%.*s", (int)(fn_len < 26 ? fn_len : 26), fn);
            cmdlog(kind, payload, payload_len, target, target_len);
        }

        if (fn_len == 10 && memcmp(fn, "scan_tools", 10) == 0) {
            // args = {"entries": "<line-oriented base64 catalog>"}.
            // json_get_str_decoded works on any object substring, so we can
            // call it directly on the nested `args` range (with proper
            // \t/\n/\"/\\ unescape, incl. \uXXXX).
            const char *raw = NULL; size_t raw_len = 0;
            if (!args || !json_get_str(args, args_len, "entries", &raw, &raw_len)) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "scan_tools requires args.entries");
                return 0;
            }
            char *buf = malloc(raw_len + 1);
            if (!buf) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, "out of memory");
                return 0;
            }
            size_t entries_len = 0;
            if (!json_get_str_decoded(args, args_len, "entries", buf, raw_len + 1, &entries_len)) {
                free(buf);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "scan_tools: malformed args.entries");
                return 0;
            }
            cmdlog("call:scan_tools", payload, payload_len, buf, entries_len);   // probe commands, base64 per field
            // The scan shells out to ~57 tools (seconds of wall time), so it
            // runs off-loop; the result comes back through jobs_poll. One at a
            // time: the backend only ever scans on connect or explicit request.
            if (bridge_jobs_count(&e->jobs, BRIDGE_JOB_SCAN) > 0) {
                free(buf);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "scan_tools already running");
                return 0;
            }
            int started = bridge_job_start(&e->jobs, BRIDGE_JOB_SCAN, buf, entries_len,
                                           monotonic_ms(), SCAN_JOB_TIMEOUT_MS,
                                           req, req_len, aid, aid_len, eid, eid_len);
            free(buf);
            if (started != 0)
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "scan_tools: failed to start worker");
        } else if (fn_len == 14 && memcmp(fn, "write_file_b64", 14) == 0) {
            // args: {path, dataB64, offset?: N|-1, truncate?: bool}
            //   offset = 0 / omitted → write from start (truncate default=true)
            //   offset = -1          → append (truncate must be false)
            //   offset > 0           → pwrite (truncate default=false)
            // Result: {bytesWritten, totalSize}
            #ifdef _WIN32
            #  define wfb_close(fd)        _close(fd)
            #  define wfb_fstat(fd, st)    _fstati64((fd), (st))
            #  define WFB_STAT             struct _stati64
            #else
            #  define wfb_close(fd)        close(fd)
            #  define wfb_fstat(fd, st)    fstat((fd), (st))
            #  define WFB_STAT             struct stat
            #endif

            #define WFB_FAIL(msg) do { \
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, (msg)); \
                free(path); free(decoded); \
                if (fd >= 0) wfb_close(fd); \
                return 0; \
            } while (0)

            char *path = NULL, *decoded = NULL;
            int fd = -1;

            const char *praw = NULL; size_t praw_len = 0;
            if (!args || !json_get_str(args, args_len, "path", &praw, &praw_len) || praw_len == 0)
                WFB_FAIL("write_file_b64 requires args.path");
            path = malloc(praw_len + 1);
            if (!path) WFB_FAIL("out of memory");
            size_t plen = 0;
            if (!json_get_str_decoded(args, args_len, "path", path, praw_len + 1, &plen))
                WFB_FAIL("write_file_b64: malformed args.path");
            (void)plen;

            // Expand a leading ~ ourselves — this path never touches the shell.
            char *expanded = bridge_expand_tilde(path);
            if (expanded) { free(path); path = expanded; }

            const char *b64 = NULL; size_t b64_len = 0;
            if (!json_get_str(args, args_len, "dataB64", &b64, &b64_len))
                WFB_FAIL("write_file_b64 requires args.dataB64");

            // json_get_long → `long` is 32-bit on Windows LLP64. The bridge's parser
            // doesn't expose i64; offsets >2GB on Windows aren't supported today.
            long offset = 0;
            json_get_long(args, args_len, "offset", &offset);
            if (offset < -1) WFB_FAIL("write_file_b64: offset must be >= -1");

            int truncate_set = 0, truncate_val = 0;
            if (json_get_bool(args, args_len, "truncate", &truncate_val)) truncate_set = 1;
            // Default: truncate iff we're writing from the start. Append + truncate
            // is incoherent (would truncate to dec_len, corrupting the file).
            int do_truncate = truncate_set ? truncate_val : (offset == 0);
            if (offset < 0 && do_truncate)
                WFB_FAIL("write_file_b64: cannot combine offset=-1 (append) with truncate=true");

            size_t dec_cap = b64_len / 4 * 3 + 4;
            decoded = malloc(dec_cap);
            if (!decoded) WFB_FAIL("out of memory");
            size_t dec_len = b64_decode(b64, b64_len, decoded, dec_cap);
            if (dec_len == 0 && b64_len > 0) WFB_FAIL("write_file_b64: invalid base64");

#ifdef _WIN32
            int flags = _O_WRONLY | _O_CREAT | _O_BINARY;
            if (offset < 0) flags |= _O_APPEND;
            fd = bridge_policy_open(path, flags, _S_IREAD | _S_IWRITE);
#else
            int flags = O_WRONLY | O_CREAT;
            if (offset < 0) flags |= O_APPEND;
            // 0600: the backend writes secrets/configs it can't classify;
            // owner-only is the safe default, the caller can chmod wider.
            fd = bridge_policy_open(path, flags, 0600);
#endif
            if (fd < 0) {
                if (errno == EACCES && g_policy.active) {
                    char em[2200];
                    WFB_FAIL(bridge_policy_deny_msg(path, em, sizeof em));
                }
                WFB_FAIL("write_file_b64: open failed");
            }

            // Write in a loop — handle short writes / EINTR on regular files.
            // pwrite/write on a regular file rarely short-writes, but be safe.
            size_t written = 0;
            while (written < dec_len) {
                long long wn;
                size_t remain = dec_len - written;
#ifdef _WIN32
                if (written == 0 && offset > 0) {
                    if (_lseeki64(fd, (int64_t)offset, SEEK_SET) < 0)
                        WFB_FAIL("write_file_b64: seek failed");
                }
                unsigned int chunk = remain > (1u << 30) ? (1u << 30) : (unsigned int)remain;
                wn = _write(fd, (char *)decoded + written, chunk);
#else
                if (offset > 0) wn = pwrite(fd, (char *)decoded + written, remain, (off_t)offset + (off_t)written);
                else            wn = write(fd,  (char *)decoded + written, remain);
                if (wn < 0 && errno == EINTR) continue;
#endif
                if (wn <= 0) WFB_FAIL("write_file_b64: write failed");
                written += (size_t)wn;
            }

            int64_t end_off = (offset > 0 ? offset : 0) + (int64_t)dec_len;
            if (do_truncate) {
#ifdef _WIN32
                if (_chsize_s(fd, end_off) != 0) WFB_FAIL("write_file_b64: truncate failed");
#else
                if (ftruncate(fd, (off_t)end_off) != 0) WFB_FAIL("write_file_b64: truncate failed");
#endif
            }

            // Total file size after the write (post-truncate if applied).
            WFB_STAT st;
            int64_t total = end_off;
            if (wfb_fstat(fd, &st) == 0) total = (int64_t)st.st_size;
            wfb_close(fd); fd = -1;

            char result[96];
            int rn = snprintf(result, sizeof result,
                              "{\"bytesWritten\":%zu,\"totalSize\":%lld}",
                              dec_len, (long long)total);
            send_function_call_result(e, req, req_len, aid, aid_len, eid, eid_len, result, (size_t)rn);
            free(path); free(decoded);
            #undef WFB_FAIL
            #undef WFB_STAT
            #undef wfb_close
            #undef wfb_fstat
        } else if (fn_len == 13 && memcmp(fn, "read_file_b64", 13) == 0) {
            // Read half of write_file_b64. args: {path, offset?: N, length?: N}
            // Returns ONE bounded chunk per call; the backend loops and
            // reassembles (Noise frames cap at MAX_MSG, so a whole file can't
            // ship in one frame). `length` is clamped to RFB_CHUNK_MAX — a
            // multiple of 3, so concatenated base64 chunks decode as one stream.
            // Result: {bytesRead, totalSize, eof, dataB64}
            #ifdef _WIN32
            #  define rfb_close(fd)        _close(fd)
            #  define rfb_fstat(fd, st)    _fstati64((fd), (st))
            #  define RFB_STAT             struct _stati64
            #  define RFB_ISREG(st)        (((st).st_mode & _S_IFMT) == _S_IFREG)
            #else
            #  define rfb_close(fd)        close(fd)
            #  define rfb_fstat(fd, st)    fstat((fd), (st))
            #  define RFB_STAT             struct stat
            #  define RFB_ISREG(st)        S_ISREG((st).st_mode)
            #endif
            #define RFB_CHUNK_MAX 45000L
            // Per-chunk reads: this process never holds more than one chunk.
            // The whole-file (reassembling) path is capped at 50MB by the
            // backend; ranged snippet reads go up to this.
            #define RFB_MAX_FILE  (200LL * 1000 * 1000)

            #define RFB_FAIL(msg) do { \
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, (msg)); \
                free(path); free(data); free(b64); free(result); \
                if (fd >= 0) rfb_close(fd); \
                return 0; \
            } while (0)

            char *path = NULL, *b64 = NULL, *result = NULL;
            uint8_t *data = NULL;
            int fd = -1;

            const char *praw = NULL; size_t praw_len = 0;
            if (!args || !json_get_str(args, args_len, "path", &praw, &praw_len) || praw_len == 0)
                RFB_FAIL("read_file_b64 requires args.path");
            path = malloc(praw_len + 1);
            if (!path) RFB_FAIL("out of memory");
            size_t plen = 0;
            if (!json_get_str_decoded(args, args_len, "path", path, praw_len + 1, &plen))
                RFB_FAIL("read_file_b64: malformed args.path");
            (void)plen;

            char *expanded = bridge_expand_tilde(path);
            if (expanded) { free(path); path = expanded; }

            // Same LLP64 caveat as write_file_b64: offsets >2GB unsupported on
            // Windows — irrelevant under the 200MB file cap.
            long offset = 0, length = RFB_CHUNK_MAX;
            json_get_long(args, args_len, "offset", &offset);
            json_get_long(args, args_len, "length", &length);
            if (offset < 0) RFB_FAIL("read_file_b64: offset must be >= 0");
            if (length < 1 || length > RFB_CHUNK_MAX) length = RFB_CHUNK_MAX;

#ifdef _WIN32
            fd = bridge_policy_open(path, _O_RDONLY | _O_BINARY, 0);
#else
            fd = bridge_policy_open(path, O_RDONLY, 0);
#endif
            // "not found" is load-bearing: the backend adapter tries the next
            // workspace-root candidate on this exact message.
            if (fd < 0) {
                if (errno == EACCES && g_policy.active) {
                    char em[2200];
                    RFB_FAIL(bridge_policy_deny_msg(path, em, sizeof em));
                }
                RFB_FAIL(errno == ENOENT ? "read_file_b64: not found" : "read_file_b64: open failed");
            }

            RFB_STAT st;
            if (rfb_fstat(fd, &st) != 0) RFB_FAIL("read_file_b64: stat failed");
            if (!RFB_ISREG(st)) RFB_FAIL("read_file_b64: not a regular file");
            int64_t total = (int64_t)st.st_size;
            if (total > RFB_MAX_FILE) RFB_FAIL("read_file_b64: file too large (max 200MB)");

            data = malloc((size_t)length);
            if (!data) RFB_FAIL("out of memory");

            size_t got = 0;
            while (got < (size_t)length) {
                long long rn2;
#ifdef _WIN32
                if (got == 0 && _lseeki64(fd, (int64_t)offset, SEEK_SET) < 0)
                    RFB_FAIL("read_file_b64: seek failed");
                rn2 = _read(fd, (char *)data + got, (unsigned int)((size_t)length - got));
#else
                rn2 = pread(fd, data + got, (size_t)length - got, (off_t)offset + (off_t)got);
                if (rn2 < 0 && errno == EINTR) continue;
#endif
                if (rn2 < 0) RFB_FAIL("read_file_b64: read failed");
                if (rn2 == 0) break;  // EOF
                got += (size_t)rn2;
            }
            rfb_close(fd); fd = -1;

            size_t b64_cap = ((got + 2) / 3) * 4 + 1;
            b64 = malloc(b64_cap);
            if (!b64) RFB_FAIL("out of memory");
            size_t bn = b64_encode(data, got, b64, b64_cap);
            if (bn == 0 && got > 0) RFB_FAIL("read_file_b64: encode failed");

            int eof = (int64_t)offset + (int64_t)got >= total;
            size_t rcap = bn + 128;
            result = malloc(rcap);
            if (!result) RFB_FAIL("out of memory");
            int rn = snprintf(result, rcap,
                              "{\"bytesRead\":%zu,\"totalSize\":%lld,\"eof\":%s,\"dataB64\":\"%s\"}",
                              got, (long long)total, eof ? "true" : "false", bn ? b64 : "");
            if (rn < 0 || (size_t)rn >= rcap) RFB_FAIL("read_file_b64: result overflow");
            send_function_call_result(e, req, req_len, aid, aid_len, eid, eid_len, result, (size_t)rn);
            free(path); free(data); free(b64); free(result);
            #undef RFB_FAIL
            #undef RFB_CHUNK_MAX
            #undef RFB_MAX_FILE
            #undef RFB_STAT
            #undef RFB_ISREG
            #undef rfb_close
            #undef rfb_fstat
        } else if (fn_len == 10 && memcmp(fn, "file_grant", 10) == 0) {
            // args: {path}. Mints a capability token for streaming this one
            // file from the loopback port (file_server.h) — the caller's
            // browser, if on this machine, fetches
            // http://127.0.0.1:<identity_port>/file?t=<token> with Range support.
            // Result: {token, port, totalSize}
            const char *praw = NULL; size_t praw_len = 0;
            if (e->identity_fd == WS_INVALID_FD) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "file_grant: loopback port not held by this bridge");
                return 0;
            }
            if (!args || !json_get_str(args, args_len, "path", &praw, &praw_len) || praw_len == 0) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, "file_grant requires args.path");
                return 0;
            }
            char *path = malloc(praw_len + 1);
            size_t plen = 0;
            if (!path || !json_get_str_decoded(args, args_len, "path", path, praw_len + 1, &plen)) {
                free(path);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, "file_grant: malformed args.path");
                return 0;
            }
            char *expanded = bridge_expand_tilde(path);
            if (expanded) { free(path); path = expanded; }
            char token[FILE_GRANT_TOKEN_LEN + 1], gerr[2300];
            long long size = 0;
            if (bridge_file_grant(path, token, sizeof token, &size, gerr, sizeof gerr) != 0) {
                free(path);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, gerr);
                return 0;
            }
            free(path);
            char result[160];
            int rn = snprintf(result, sizeof result, "{\"token\":\"%s\",\"port\":%d,\"totalSize\":%lld}",
                              token, e->identity_port, size);
            send_function_call_result(e, req, req_len, aid, aid_len, eid, eid_len, result, (size_t)rn);
        } else if (fn_len == 9 && memcmp(fn, "cdp_local", 9) == 0) {
            // args: {resourceId, secret, tokenHash}. The backend
            // vouches that this machine's browser extension (RESOURCE_HOST) may
            // meet us on the loopback port (cdp_local.h). Result: {port}.
            char rid[129], sec[129], th[41]; size_t l1 = 0, l2 = 0, l3 = 0;
            if (e->identity_fd == WS_INVALID_FD) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "cdp_local: loopback port not held by this bridge");
                return 0;
            }
            if (!args || !json_get_str_decoded(args, args_len, "resourceId", rid, sizeof rid, &l1)
                || !json_get_str_decoded(args, args_len, "secret", sec, sizeof sec, &l2)
                || !json_get_str_decoded(args, args_len, "tokenHash", th, sizeof th, &l3)
                || cdp_local_grant(rid, sec, th) != 0) {
                noise_wipe(sec, sizeof sec);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, "cdp_local requires args.resourceId, secret, tokenHash");
                return 0;
            }
            noise_wipe(sec, sizeof sec);
            char result[48];
            int rn = snprintf(result, sizeof result, "{\"port\":%u}", (unsigned)e->identity_port);
            send_function_call_result(e, req, req_len, aid, aid_len, eid, eid_len, result, (size_t)rn);
        } else if (fn_len == 21 && memcmp(fn, "preview_register_port", 21) == 0) {
            // live_preview: allow the relay to serve this local port (see
            // preview.c). Probes first so the agent gets an immediate
            // "nothing listening" error.
            long port = 0;
            if (!args || !json_get_long(args, args_len, "port", &port) || port < 1 || port > 65535) {
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len,
                                         "preview_register_port requires args.port (1-65535)");
                return 0;
            }
            char perr[160];
            if (bridge_preview_probe_port((int)port, perr, sizeof perr) != 0) {
                char errmsg[224];
                snprintf(errmsg, sizeof errmsg, "Nothing is listening on 127.0.0.1:%ld", port);
                send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, errmsg);
                return 0;
            }
            bridge_preview_allow_port((int)port);
            char result[64];
            int rn = snprintf(result, sizeof result, "{\"port\":%ld,\"registered\":true}", port);
            send_function_call_result(e, req, req_len, aid, aid_len, eid, eid_len, result, (size_t)rn);
            fprintf(stderr, "preview: port %ld registered\n", port);
        } else {
            char errmsg[160];
            snprintf(errmsg, sizeof errmsg,
                     "Unknown function: %.*s. Available: scan_tools, write_file_b64, read_file_b64, file_grant, cdp_local, preview_register_port",
                     (int)fn_len, fn);
            send_function_call_error(e, req, req_len, aid, aid_len, eid, eid_len, errmsg);
        }
    } else if (IS("task_kill")) {
        // {pid[, requestId]}: ^C through the PTY (reaches native Windows exes
        // too), SIGKILL/TerminateJobObject after BG_KILL_GRACE_MS. TASK_EXIT
        // follows from the normal exit path with killed:true.
        const char *rid = NULL; size_t rid_len = 0;
        int has_rid = json_get_str(msg, msg_len, "requestId", &rid, &rid_len) && rid_len > 0 && is_valid_id(rid, rid_len);
        long pid = 0; long long started = 0;
        session_t *s = json_get_long(msg, msg_len, "pid", &pid) ? find_task(e, pid) : NULL;
        // Optional startedAt: the caller's task, not a later one that reused the pid.
        int has_started = json_get_i64(msg, msg_len, "startedAt", &started);
        if (s && (has_started < 0 || (has_started && (int64_t)started != s->bg_started_wall))) s = NULL;
        if (!s)
            return has_rid ? send_req_error(e, NULL, 0, rid, rid_len, "TASK_NOT_FOUND", "no running background task with that pid")
                           : send_error(e, NULL, 0, NULL, 0, "TASK_NOT_FOUND", "no running background task with that pid");
        s->bg_killed = 1;
        if (!s->bg_kill_at_ms) s->bg_kill_at_ms = monotonic_ms() + BG_KILL_GRACE_MS;
        (void)bridge_pty_write_input_nb(&s->pty, "\x03", 1);   // full queue: escalation covers it
        if (has_rid) send_ack(e, rid, rid_len);
    } else if (IS("task_list")) {
        const char *rid = NULL; size_t rid_len = 0;
        if (!(json_get_str(msg, msg_len, "requestId", &rid, &rid_len) && is_valid_id(rid, rid_len))) rid_len = 0;
        send_task_list(e, rid, rid_len);
    } else if (IS("keep_awake")) {
        // Owner's HostCard toggle. Persisted to config.json (not a security
        // file — see keep_awake.h); the hold follows on the next tick.
        int on = 0;
        if (e->mayfly || !json_get_bool(msg, msg_len, "enabled", &on)) return 0;
        keep_awake_set(on);
        send_keep_awake_state(e);
        return 0;
    } else if (IS("cloud_ssh_offer") || IS("cloud_ssh_config")) {
        return handle_cloud_ssh(e, IS("cloud_ssh_offer"), msg, msg_len);
    } else if (IS("adb:key") || IS("adb:wake")) {
#ifndef _WIN32
        const char *payload = NULL; size_t payload_len = 0;
        if (json_get_obj(msg, msg_len, "payload", &payload, &payload_len)) {
            if (IS("adb:wake")) adb_relay_wake(&e->adb, payload, payload_len);
            else adb_key_store(payload, payload_len);
        }
#endif   // Windows: not yet (its adb keeps the machine's own key)
        return 0;
    } else if (IS("adb:data") || IS("adb:close")) {
        const char *payload = NULL; size_t payload_len = 0;
        if (!json_get_obj(msg, msg_len, "payload", &payload, &payload_len)) return 0;
        if (IS("adb:data")) adb_relay_on_data(&e->adb, payload, payload_len);
        else                adb_relay_on_close(&e->adb, payload, payload_len);
        return 0;
    } else if (IS("shell:close") || IS("shell:ready") || IS("shell:data") || IS("shell:wait")) {
        const char *payload = NULL; size_t payload_len = 0;
        if (!json_get_obj(msg, msg_len, "payload", &payload, &payload_len)) return 0;
        if (IS("shell:close"))      shell_relay_on_close(&e->shell, payload, payload_len);
        else if (IS("shell:ready")) shell_relay_on_ready(&e->shell, payload, payload_len);
        else if (IS("shell:wait"))  shell_relay_on_wait(&e->shell, payload, payload_len);
        else                        shell_relay_on_data(&e->shell, payload, payload_len);
        return 0;
    } else if (IS("preview:ws_open") || IS("preview:ws_data") || IS("preview:ws_close")) {
        const char *payload = NULL; size_t payload_len = 0;
        if (!json_get_obj(msg, msg_len, "payload", &payload, &payload_len)) return 0;
        if (IS("preview:ws_open"))       preview_ws_on_open(&e->preview_ws, payload, payload_len);
        else if (IS("preview:ws_data"))  preview_ws_on_data(&e->preview_ws, payload, payload_len);
        else                             preview_ws_on_close(&e->preview_ws, payload, payload_len);
        return 0;
    } else if (type_len > 12 && memcmp(type, "preview:tcp_", 12) == 0) {
        const char *payload = NULL; size_t payload_len = 0;
        if (json_get_obj(msg, msg_len, "payload", &payload, &payload_len))
            preview_tcp_on_frame(&e->preview_tcp, type + 12, type_len - 12, payload, payload_len);
        return 0;
    } else if (IS("preview:http_request")) {
        // live_preview relay fetch. Payload-wrapped like FUNCTION_CALL_*:
        // {"payload":{requestId, port, method, path, headers{}, bodyB64?}}.
        // Responses stream back as preview:http_response_chunk frames (the
        // Noise transport caps frames at 64KB — see preview.c).
        const char *payload = NULL; size_t payload_len = 0;
        if (!json_get_obj(msg, msg_len, "payload", &payload, &payload_len))
            return send_error(e, NULL, 0, NULL, 0, "MISSING_PAYLOAD",
                              "preview:http_request requires payload object");
        // The fetch blocks on a local socket for up to 20s, so it runs
        // off-loop and its chunk frames are forwarded from jobs_poll.
        const char *prid = NULL; size_t prid_len = 0;
        json_get_str(payload, payload_len, "requestId", &prid, &prid_len);
        // Authorize here, not in the worker: the allowlist is registered in
        // this process and a worker starts with an empty one.
        char perr[128];
        if (bridge_preview_authorize(payload, payload_len, perr, sizeof perr) != 0) {
            if (prid_len) send_preview_error(e, prid, prid_len, perr);
            return 0;
        }
        if (bridge_job_start(&e->jobs, BRIDGE_JOB_PREVIEW, payload, payload_len,
                             monotonic_ms(), PREVIEW_JOB_TIMEOUT_MS,
                             prid, prid_len, NULL, 0, NULL, 0) != 0 && prid_len)
            send_preview_error(e, prid, prid_len,
                               bridge_jobs_count(&e->jobs, BRIDGE_JOB_PREVIEW) >= BRIDGE_JOB_MAX
                                   ? "preview: too many concurrent requests"
                                   : "preview: failed to start worker");
    }

    #undef IS
    return 0;
}

// ── Main loop ───────────────────────────────────────────────────────────────

// Per-tick: reap, deadline, pause-probe, PTY drain (non-blocking).
// Idle sessions live forever; slot pressure handled via LRU on the next RUN.
static int pty_has_unread(session_t *s) {
    struct pollfd p = { .fd = bridge_pty_pollfd(&s->pty), .events = POLLIN };
    return p.fd >= 0 && poll(&p, 1, 0) > 0 && (p.revents & POLLIN);
}

static void service_sessions(edge_t *e) {
    bridge_pty_reap_orphans(/*kill_now=*/0);
    int64_t now = monotonic_ms();

    // Reap exited shells; if a step was in flight, surface STEP_DONE first
    // so the backend's pending RUN promise settles cleanly.
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active) continue;
        // A task's log must be complete: read what the shell left in the PTY
        // before reaping it (the drain below runs after this loop). A sentinel
        // found here finishes the task the normal way and frees the slot.
        // Budgeted like the main drain: a chatty live task must not starve the
        // loop, and an exited shell's leftovers are far below it.
        for (size_t got = 0; s->active && s->bg && got < 1u << 20; ) {
            long r = forward_pty_output(e, s);
            if (r <= 0) break;
            got += (size_t)r;
        }
        if (!s->active) continue;
        int code;
        if (bridge_pty_reap(&s->pty, &code)) {
            if (s->state == SESS_RUNNING) {
                if (s->draining_begin) {
                    // Died before the wrapper's begin marker was seen: the
                    // drain ate whatever it printed (e.g. a broken shell
                    // binary's "not found", or a failed `cd`). Never report
                    // that as a silent "(no output)" — say what happened.
                    char em[192];
                    int en = snprintf(em, sizeof em,
                        "bridge: shell exited (code %d) before the command-start marker was seen — "
                        "shell startup or cwd failed; its output was suppressed\n", code);
                    if (en > 0) send_output_bytes(e, s, (const uint8_t *)em,
                                                  (size_t)en < sizeof em ? (size_t)en : sizeof em - 1);
                    s->tail_len = 0;
                }
                if (s->tail_len > 0) {
                    ob_append(e, s, s->tail_buf, s->tail_len);
                    s->tail_len = 0;
                }
                ob_finish(e, s);
                if (s->bg) send_task_exit(e, s, /*has_code=*/1, code);
                else send_step_done(e, s, /*has_code=*/1, code, /*timedOut=*/0);
                // Shell already exited — outer block owns the close. Clear
                // one_shot so run_finish doesn't try to SIGKILL/close again.
                s->one_shot = 0;
                run_finish(s);
            }
            send_exit(e, s, code);
            bridge_pty_close(&s->pty);
            s->active = 0;
            unstage_wrapper_file(s);
        }
    }

    // Per-step deadline: park the step exactly like the probe does — the
    // backend keeps the run, the agent gets a pid and can feed stdin or ^C
    // via bridge_exec(pid, ...). The deadline is where a prompt the probe
    // missed surfaces: Windows ConPTY has no "blocked on stdin" signal at all
    // (pty_win.c), and on Linux the probe goes blind in containers on 6.x
    // kernels (/proc/<pid>/syscall EPERM, wchan `wait_woken`) or when the
    // prompt's output was redirected away. Settling instead left the command
    // running unaddressed — a hung `apt-get` (tzdata prompt) kept the dpkg
    // lock while the agent only saw "exit code -1".
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || s->state != SESS_RUNNING || s->deadline_ms == 0) continue;
        if (now < s->deadline_ms) continue;
        // Unread output first: it may hold the sentinel of a command that
        // finished in time (e.g. while a reconnect held the drain back). The
        // drain below settles it; if it doesn't, the next tick parks/settles.
        if (pty_has_unread(s)) continue;
        // ...unless the RUN declared itself non-interactive: nothing can be
        // typed, so a park would strand the step instead of reporting it.
        // Settle it; one-shot sessions are torn down by run_finish().
        if (!s->no_input) {
            park_step(e, s, /*password_prompt=*/0, "timeout");   // converts when bg_on_park
            continue;
        }
        if (s->bg_on_park && bg_handoff(e, s, "timeout", 0) == 0) continue;
        if (s->tail_len > 0) {
            ob_append(e, s, s->tail_buf, s->tail_len);
            s->tail_len = 0;
        }
        ob_finish(e, s);
        send_step_done(e, s, /*has_code=*/0, 0, /*timedOut=*/1);
        run_finish(s);
    }

    // Awaiting-input probe: see PAUSE_POLL_MS / PAUSE_CONFIRM_TICKS comments above.
    // One tick for every session, not a timer each: the sessions due on it
    // share a single /proc scan, whatever their number.
    int probe_tick = now - e->probe_tick_ms >= PAUSE_POLL_MS;
    if (probe_tick) { e->probe_tick_ms = now; bridge_pty_probe_share(1); }
    for (int i = 0; probe_tick && i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || s->state != SESS_RUNNING || s->parked || s->no_input) continue;
        if (now - s->last_pause_poll_ms < (s->bg ? BG_PAUSE_POLL_MS : PAUSE_POLL_MS)) continue;
        s->last_pause_poll_ms = now;

        // Skip during ldisc-drain after large writes (multi-MB base64) —
        // the shell legitimately sits in read() waiting on *us*, not user stdin.
        if (now - s->last_input_ms < INPUT_GRACE_MS) { s->pause_consec_ticks = 0; continue; }

        long fg = 0; int pwd = 0;
        int blocked = bridge_pty_probe_blocked(&s->pty, /*echo_baseline=*/0, &fg, &pwd);
        // RUN's PTY starts with ECHO off, so the probe's echo-off password
        // signal can never fire here — the prompt text itself is the tell.
        int tail = output_tail_is_prompt(s);
        if (blocked == 2 && (now - s->last_active_ms < (s->bg ? BG_OPAQUE_QUIET_MS : OPAQUE_QUIET_MS) || !tail)) blocked = 0;
        if (!blocked) {
            s->pause_consec_ticks = 0;
            // A reported wait ends only when the PTY saw output or input since:
            // a sleeper the probe can't see into (poll/select, result 2) reads
            // as not blocked whenever a timer wakes it, and dropping the wait
            // on that re-reported the same silent line every second.
            if (s->bg && s->bg_awaiting && s->last_active_ms != s->bg_await_mark_ms) send_task_state(e, s, 0);
            continue;
        }
        if (++s->pause_consec_ticks != PAUSE_CONFIRM_TICKS) continue;

        if (s->bg) { if (!s->bg_awaiting) send_task_state(e, s, 1); continue; }
        park_step(e, s, pwd || tail == 2, "probe");
    }
    if (probe_tick) bridge_pty_probe_share(0);

    // Background tasks: feed new .input bytes into the PTY; escalate a
    // TASK_KILL whose ^C was ignored.
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || !s->bg) continue;
        if (s->bg_kill_at_ms && now >= s->bg_kill_at_ms) {
            s->bg_kill_at_ms = 0;
            fprintf(stderr, "background task pid %ld ignored ^C — SIGKILL\n", SHELL_PID(s));
            bridge_pty_kill_tree(&s->pty);   // reap → TASK_EXIT
            continue;
        }
        // Not before the command starts: bytes typed while the shell is still
        // reading the wrapper line are consumed by its line reader (measured:
        // lost under Git Bash/ConPTY), and the file keeps them until then.
        if (s->draining_begin || now - s->bg_in_poll_ms < PAUSE_POLL_MS) continue;
        s->bg_in_poll_ms = now;
        // Non-blocking: a task that isn't reading stdin keeps its bytes in
        // the file (in_off only advances by what the PTY took) instead of
        // stalling the loop. Peek is bounded so a 4 KB slice per tick.
        uint8_t in[BUF_SIZE];
        long n = bg_task_peek_input(&s->bgt, in, sizeof in);
        if (n <= 0) continue;
        long took = bridge_pty_write_input_nb(&s->pty, in, (size_t)n);
        if (took < 0) { fprintf(stderr, "background task pid %ld: PTY input write failed\n", SHELL_PID(s)); continue; }
        if (took == 0) continue;
        s->bgt.in_off += took;
        s->last_input_ms = s->last_active_ms = monotonic_ms();
        s->pause_consec_ticks = 0;
        if (s->bg_awaiting) send_task_state(e, s, 0);
    }

    // Drain PTY masters (non-blocking; returns 0 on EAGAIN). Drain each session
    // until it stops yielding a full buffer, so large output doesn't trickle
    // one BUF_SIZE chunk per loop tick (which, with the PTY fd in the pollset,
    // would spin the loop). A per-session byte budget keeps one noisy session
    // from starving others; leftover bytes are picked up next tick.
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        size_t drained = 0;
        // s->active can flip to 0 mid-drain (sentinel → run_finish), so re-check.
        // Backpressure: leave PTY bytes in the kernel buffer while the WS TX
        // queue is backed up (slow network) instead of ballooning it — the
        // next tick picks them up after ws_io_out drains.
        // A background task writes to its file, not the socket: exempt.
        while (s->active && drained < 1u << 20 && (s->bg || e->ws.tx_len < 1u << 20)) {
            long n = forward_pty_output(e, s);
            if (n <= 0) break;
            drained += (size_t)n;
        }
    }

    // Age-based half of the OUTPUT coalescer: ship a partial batch once it has
    // waited OUT_FLUSH_MS, so a slow trickle (progress bar, tail -f) still
    // streams live. Runs after the drain so this tick's bytes can join it.
    int64_t after_drain = monotonic_ms();
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (!s->active || s->obuf_len == 0) continue;
        if (after_drain - s->obuf_since_ms >= OUT_FLUSH_MS) flush_output(e, s);
    }
}

// The backend can receive frames: this connection is authenticated and open.
static int link_up(const edge_t *e) { return e->auth_confirmed && !e->ws.closed; }

// Sessions are serviced only over a live link. A reconnect has a window
// (TCP + Noise handshake + auth) where send_json drops every frame; a step
// that settled in it (a tfa-* CLI dying with its relay stream does, at once)
// lost its STEP_DONE while run_finish closed the shell, and the agent waited
// out the whole api_call timeout on a command that was long gone. Until the
// link is up the PTY bytes stay in the kernel buffer, exactly as they do while
// the reconnect loop sleeps.
static void service_sessions_linked(edge_t *e) {
    if (link_up(e)) service_sessions(e);
}

// shell_relay.h `run`: a local agent (tfa-agent) runs its own commands through the RUN path above, with the frames
// going down its socket instead of to the backend. Only a process started from one of this bridge's shells has the
// token. One-shot foreground runs only: nothing here outlives the connection.
static int live_run_token(edge_t *e, const char *token) {
    if (!*token) return 0;
    if (!strcmp(token, e->subagent_token)) return 1;
    for (int i = 0; i < g_max_sessions; i++) {
        session_t *s = &e->sessions[i];
        if (s->active && !s->local && s->state == SESS_RUNNING && !strcmp(token, s->run_token)) return 1;
    }
    return 0;
}

static int local_run_cb(void *ctx, uint32_t id, int ev, const char *p, size_t n) {
    edge_t *e = ctx;
    if (ev == SHELL_LOCAL_OPEN) {
        if (n >= sizeof e->subagent_token || !live_run_token(e, p)) return 0;
        for (int i = 0; i < SHELL_MAX_STREAMS; i++)
            if (e->shell.streams[i].id == id) strcpy(e->shell.streams[i].run_token, p);
        e->local_open++;
        return 1;
    }
    if (ev == SHELL_LOCAL_BUSY) {
        for (int i = 0; i < g_max_sessions; i++) if (e->sessions[i].active && e->sessions[i].local == id) return 1;
        return 0;
    }
    if (ev == SHELL_LOCAL_CLOSE) {
        e->local_open--;
        for (int i = 0; i < g_max_sessions; i++) {
            session_t *s = &e->sessions[i];
            if (!s->active || s->local != id) continue;
            fprintf(stderr, "local run client left: closing %s\n", s->session_id);
            s->local = 0;
            s->one_shot = 1;
            bridge_pty_kill_tree(&s->pty);   // the command too, not only its shell
            run_finish(s);
        }
        return 1;
    }
    const char *type = NULL, *v = NULL; size_t tl = 0, vl = 0; int flag = 0;
    e->local_now = id;
    for (int i = 0; i < SHELL_MAX_STREAMS; i++)
        if (e->shell.streams[i].id == id) e->local_token = e->shell.streams[i].run_token;
    if (!e->local_token || !live_run_token(e, e->local_token))
        send_error(e, NULL, 0, NULL, 0, "EXPIRED", "the parent run ended");
    else if (!json_get_str(p, n, "type", &type, &tl) || tl != 3 || memcmp(type, "run", 3) != 0 ||
        json_get_str(p, n, "sessionId", &v, &vl) || json_get_bool(p, n, "detached", &flag) ||
        json_get_bool(p, n, "background", &flag) || json_get_bool(p, n, "backgroundOnPark", &flag))
        send_error(e, NULL, 0, NULL, 0, "UNSUPPORTED", "a local client sends plain one-shot `run` frames only");
    else handle_command(e, p, n);
    e->local_token = NULL;
    e->local_now = 0;
    return 1;
}

static void on_ws_msg(uint8_t op, const uint8_t *data, size_t len, void *ctx) {
    edge_t *e = ctx;
    if (op != WS_OP_BINARY) return;
    long n = noise_ws_recv(&e->noise, data, len, e->msg_buf, sizeof(e->msg_buf));
    if (n < 0) {
        fail(e, e->noise.handshake_done
                ? "noise decrypt failed (corrupt frame, replay, or out-of-order)"
                : "noise handshake failed (server identity changed — re-run `todoforai-bridge login`)");
        return;
    }
    if (n == 0) {
        // Handshake just completed → send auth. Identity is deferred (see edge_t).
        // Mayfly mode piggybacks on the same credentials but asks the backend
        // for an ephemeral, task-scoped registration (see edge_t.mayfly).
        char auth[2048]; size_t u = 0;
        if (json_emit_raw(auth, sizeof auth, &u, "{", 1) < 0 ||
            jfield_str(auth, sizeof auth, &u, "type", "auth", -1, 0) < 0 ||
            (e->session_token
                ? (jfield_str(auth, sizeof auth, &u, "sessionToken", e->session_token, -1, 1) < 0 ||
                   (e->device_id && e->device_id[0] && jfield_str(auth, sizeof auth, &u, "deviceId", e->device_id, -1, 1) < 0))
                : (jfield_str(auth, sizeof auth, &u, "deviceId", e->device_id, -1, 1) < 0 ||
                   jfield_str(auth, sizeof auth, &u, "secret", e->device_secret, -1, 1) < 0)) ||
            (e->mayfly &&
             (jfield_raw(auth, sizeof auth, &u, "mayfly", "true", 1) < 0 ||
              jfield_str(auth, sizeof auth, &u, "todoId", e->mayfly_todo_id, -1, 1) < 0 ||
              jfield_str(auth, sizeof auth, &u, "workspacePath", e->mayfly_workspace, -1, 1) < 0 ||
              jfield_str(auth, sizeof auth, &u, "mayflyLease", e->mayfly_lease, -1, 1) < 0)) ||
            json_emit_raw(auth, sizeof auth, &u, "}", 1) < 0) { fail(e, "failed to build auth frame"); return; }
        if (send_json(e, auth, u) != 0) { fail(e, "failed to send auth frame"); return; }
        e->auth_sent_ms = monotonic_ms();
        return;
    }
    debug_wire("← recv", n, (const char *)e->msg_buf);
    if (!e->auth_confirmed && e->auth_sent_ms != 0) {
        // First app frame from the server post-auth (token push, ping, RUN…):
        // the server validated our device credentials.
        e->auth_confirmed = 1;
        cdp_local_backend(cdpl_check_cb, e);
        if (!e->mayfly) send_task_list(e, NULL, 0);   // reconcile tasks across reconnects
        // Re-announce foreground runs: a RUN_STARTED written into the socket
        // that just died is lost, and a run that then stays silent looks to the
        // backend like a RUN that never arrived (it fails those after a short
        // grace). Idempotent there; a no-op on the first connect.
        for (int i = 0; i < g_max_sessions; i++) {
            session_t *s = &e->sessions[i];
            if (s->active && s->state == SESS_RUNNING && !s->bg && s->run_block_id_len > 0)
                send_run_started(e, s, /*created=*/0);
        }
        if (e->user_email && e->user_email[0])
            fprintf(stderr, "✓ Authenticated as %s\n", e->user_email);
        else
            fprintf(stderr, "✓ Authenticated\n");
        if (e->mayfly) {
            // Machine-readable readiness line for the spawning CLI (stdout,
            // not stderr — it's the mayfly contract, not a log). The device
            // id the backend registered us under is `mayfly-<todoId>`.
            printf("BRIDGE_READY id=mayfly-%s\n", e->mayfly_todo_id);
            fflush(stdout);
        }
    }
    handle_command(e, (const char *)e->msg_buf, (size_t)n);
}

// ── Keep-awake (keep_awake.h) ───────────────────────────────────────────────

// Running work = a RUN step in flight or an open adb relay stream. Parked
// steps (agent driving by pid) still count: the process is alive.
static void service_keep_awake(edge_t *e) {
    // Mayfly sessions (tfa-cli --isolated) don't hold: the setting is the
    // persistent daemon's, and it can't see their work. Documented gap.
    if (e->mayfly) return;
    int busy = adb_relay_stream_count(&e->adb) > 0;
    for (int i = 0; i < g_max_sessions && !busy; i++)
        busy = e->sessions[i].active && e->sessions[i].state == SESS_RUNNING;
    if (keep_awake_tick(busy, monotonic_ms())) send_keep_awake_state(e);
}

// Apply an armed update once no PTY is busy. Idleness is the whole safety
// story: the swap ends with exit(0), and killing the process mid-RUN would
// take a user's running command with it. A bridge that is never idle simply
// updates later — the next token push re-arms this.
static void maybe_self_update(edge_t *e) {
    if (!e->update_pending) return;
    // Never in mayfly mode: the swap ends with exit(0), which would kill the
    // task-scoped session out from under the CLI that spawned it.
    if (e->mayfly) { e->update_pending = 0; return; }
    for (int i = 0; i < g_max_sessions; i++)
        if (e->sessions[i].active && e->sessions[i].state == SESS_RUNNING) return;

    // Disarm before trying, so a failure (offline, GitHub hiccup) can't retry
    // on the very next poll tick. The 12h token push re-arms it.
    e->update_pending = 0;
    if (bridge_update_apply() != 0) return;   // installer said no — keep this build
    // The new binary is on disk. Exit cleanly so the supervisor starts it;
    // idle PTYs die with us, which is what a reconnect would do to them anyway.
    fprintf(stderr, "update: installed — restarting into the new binary\n");
    exit(0);
}

static int run(edge_t *e, const char *device_id, const char *device_secret,
               const char *host, uint16_t port, const char *path,
               const uint8_t pubkey[32]) {
    e->device_id = device_id;
    e->device_secret = device_secret;
    adb_relay_drop_streams(&e->adb);   // backend streams died with the last connection
    preview_ws_close_all(&e->preview_ws); // preview WS streams died with the last connection
    preview_tcp_close_all(&e->preview_tcp);
    shell_relay_drop_streams(&e->shell, "bridge reconnected to the backend");
    if (e->identity_fd == WS_INVALID_FD && !e->mayfly) {
        e->identity_port = login_is_local_host(host) ? IDENTITY_SERVER_PORT_LOCAL : IDENTITY_SERVER_PORT;
        e->identity_fd = bridge_identity_server_open(e->identity_port);
        // Fixed port held by another daemon (e.g. a --network host container's
        // bridge, another account): our runs still need their own loopback
        // server (adb relay, cdp-local, file grants), found via
        // TODOFORAI_CDP_LOCAL_PORT — never the other daemon's.
        if (e->identity_fd == WS_INVALID_FD) {
            fprintf(stderr, "[bridge] loopback port %u taken by another process; using an ephemeral port for this bridge's runs\n", (unsigned)e->identity_port);
            e->identity_fd = bridge_identity_server_open(0);
            e->identity_port = e->identity_fd == WS_INVALID_FD ? 0 : bridge_identity_server_port(e->identity_fd);
            if (!e->identity_port && e->identity_fd != WS_INVALID_FD) { bridge_identity_server_close(e->identity_fd); e->identity_fd = WS_INVALID_FD; }
        }
        g_cdpl_port = e->identity_port;
    }
    // Derive the public HTTP API URL from the Noise host. In prod a TLS
    // terminator (nginx/Cloudflare) fronts the backend on 443 while the Noise
    // channel rides plain WS on port 80 — so the transport `port` must NOT leak
    // into an https:// URL (that yields the impossible https://host:80, which
    // TLS-handshakes against a plaintext port → "wrong version number"). Only
    // local/dev hosts carry the explicit port through.
    {
        const int local = login_is_local_host(host);
        const char *scheme = local ? "http" : "https";
        if (local && port != 80)
            snprintf(e->api_url, sizeof e->api_url, "%s://%s:%u", scheme, host, (unsigned)port);
        else
            snprintf(e->api_url, sizeof e->api_url, "%s://%s", scheme, host);
    }
    e->pinned = pubkey != NULL;
    if (noise_ws_init(&e->noise, pubkey) != 0) {
        fail(e, "failed to initialize noise (bad server pubkey?)");
        return -1;
    }
    // ws rx capacity: inbound plaintext + Noise auth tag (16) + WS header slack.
    if (ws_connect(&e->ws, host, port, path, BRIDGE_MAX_RECV_FRAME + NOISE_TAG_LEN + 16, 10000) != 0) {
        fail(e, "%s", e->ws.err);
        noise_ws_wipe(&e->noise);
        return -1;
    }
    if (noise_ws_start(&e->noise, &e->ws) != 0) {
        fail(e, "failed to start noise handshake");
        ws_close(&e->ws);
        noise_ws_wipe(&e->noise);
        return -1;
    }

    // pfds[0] is always the WS fd; remaining slots are active sessions' PTY
    // master fds so output wakes the loop immediately instead of waiting out
    // the timeout. +1 for the WS slot.
    const size_t pfds_cap = (size_t)g_max_sessions + 2 + ADB_MAX_LISTENERS + ADB_MAX_STREAMS + 1 + SHELL_MAX_STREAMS + CDPL_MAX_CONNS + PREVIEW_WS_MAX_STREAMS + PREVIEW_TCP_MAX_STREAMS;
    struct pollfd *pfds = calloc(pfds_cap, sizeof *pfds);
    if (!pfds) { fail(e, "out of memory allocating pollfds"); ws_close(&e->ws); noise_ws_wipe(&e->noise); return -1; }

    while (!e->done) {
        pfds[0].fd = e->ws.fd;
        pfds[0].events = POLLIN | (ws_want_write(&e->ws) ? POLLOUT : 0);
#ifdef _WIN32
        ULONG nfds = 1;          // WSAPoll takes ULONG; nfds_t is POSIX-only
#else
        nfds_t nfds = 1;
#endif
        // Poll the PTY of every running session. The session index is recovered
        // from the fd in service_sessions (it reads all active sessions anyway),
        // so we only need the wakeup here — no per-fd bookkeeping. Not before
        // the link is up: nothing drains them then, so they would spin the loop.
        for (int i = 0; link_up(e) && i < g_max_sessions; i++) {
            session_t *s = &e->sessions[i];
            if (s->active && s->state == SESS_RUNNING) {
                int fd = bridge_pty_pollfd(&s->pty);
                if (fd >= 0) { pfds[nfds].fd = fd; pfds[nfds].events = POLLIN; nfds++; }
            }
        }
        int identity_slot = -1;
        if (e->identity_fd != WS_INVALID_FD) {
            identity_slot = (int)nfds;
            pfds[nfds].fd = e->identity_fd; pfds[nfds].events = POLLIN; nfds++;
        }
        size_t adb_first = (size_t)nfds, adb_n = (size_t)nfds;
        adb_relay_fill_pfds(&e->adb, pfds, &adb_n, pfds_cap);
        size_t shell_first = adb_n, shell_n = adb_n;
        adb_n -= adb_first;
        shell_relay_fill_pfds(&e->shell, pfds, &shell_n, pfds_cap);
        size_t cdpl_first = shell_n, cdpl_n = shell_n;
        shell_n -= shell_first;
        cdp_local_fill_pfds(pfds, &cdpl_n, pfds_cap);
        size_t pws_first = cdpl_n, pws_n = cdpl_n;
        cdpl_n -= cdpl_first;
        preview_ws_fill_pfds(&e->preview_ws, pfds, &pws_n, pfds_cap);
        size_t ptcp_first = pws_n, ptcp_n = pws_n;
        pws_n -= pws_first;
        preview_tcp_fill_pfds(&e->preview_tcp, pfds, &ptcp_n, pfds_cap);
        ptcp_n -= ptcp_first;
#ifdef _WIN32
        nfds = (ULONG)(ptcp_first + ptcp_n);
#else
        nfds = (nfds_t)(ptcp_first + ptcp_n);
#endif
        struct pollfd *pfd = &pfds[0];
        // Keep a 50ms ceiling so the awaiting-input probe and deadline checks in
        // service_sessions still tick when neither WS nor PTY has activity.
        int pr = poll(pfds, nfds, 50);
#ifdef _WIN32
        if (pr < 0) { fail(e, "poll failed (WSA %d)", WSAGetLastError()); break; }
#else
        if (pr < 0) {
            if (errno == EINTR) continue;
            fail(e, "poll failed (errno %d)", errno);
            break;
        }
        // Orphaned mayfly (CLI SIGKILLed): exit for good — the reconnect loop
        // honours rc==0 as "done", and the backend stops the todo once our
        // slot stays empty (BridgeHandler.scheduleMayflyOrphanStop).
        if (e->mayfly_parent_pid && (long)getppid() != e->mayfly_parent_pid) {
            fprintf(stderr, "Spawning CLI is gone — mayfly session ending.\n");
            e->rc = 0; e->done = 1;
            break;
        }
#endif
        if (pr > 0) {
            if (pfd->revents & (POLLERR | POLLNVAL)) {
                fail(e, "socket error (revents=0x%x)", pfd->revents);
                break;
            }
            if (pfd->revents & (POLLIN | POLLHUP)) {
                int rc = ws_io_in(&e->ws, on_ws_msg, e);
                // Surface CLOSE frame metadata regardless of rc — a clean
                // server-initiated close arrives via ws_io_in returning 0
                // with ws.closed=1; transport errors return -1.
                if (e->ws.have_close) {
                    e->got_close_frame = 1;
                    e->close_code = e->ws.close_code;
                    snprintf(e->close_reason, sizeof e->close_reason, "%s", e->ws.close_reason);
                }
                if (rc < 0 || e->ws.closed) {
                    fail(e, "%s", e->ws.err[0] ? e->ws.err
                                : (e->identity_sent ? "peer closed connection (server died or network dropped)"
                                                    : "peer closed connection before authentication"));
                    // Best-effort flush of our queued CLOSE reply before we tear down.
                    if (ws_want_write(&e->ws)) (void)ws_io_out(&e->ws);
                    break;
                }
            }
            if (pfd->revents & POLLOUT) {
                if (ws_io_out(&e->ws) < 0) { fail(e, "%s", e->ws.err); break; }
            }
            if (identity_slot >= 0 && (pfds[identity_slot].revents & POLLIN))
                bridge_identity_server_serve(e->identity_fd, e->mayfly ? NULL : e->device_id);
            if (adb_n && e->noise.handshake_done && e->identity_sent) adb_relay_service(&e->adb, pfds, adb_first, adb_n);
            if (shell_n) shell_relay_service(&e->shell, pfds, shell_first, shell_n);
            if (cdpl_n) cdp_local_service(pfds, cdpl_first, cdpl_n);
            if (pws_n && e->noise.handshake_done && e->identity_sent) preview_ws_service(&e->preview_ws, pfds, pws_first, pws_n);
            if (ptcp_n && e->noise.handshake_done && e->identity_sent) preview_tcp_service(&e->preview_tcp, pfds, ptcp_first, ptcp_n);
        }
        shell_relay_tick(&e->shell);
        cdp_local_tick();
        // Deferred identity send — gives the backend's async validateDevice()
        // time to settle before the second frame lands on the post-auth handler.
        if (e->noise.handshake_done && !e->identity_sent &&
            e->auth_sent_ms != 0 && monotonic_ms() - e->auth_sent_ms >= 100) {
            char id[1024];
            int il = bridge_identity_json(id, sizeof id, 0);
            if (il <= 0 || send_json(e, id, (size_t)il) != 0) { fail(e, "failed to send identity frame"); break; }
            e->identity_sent = 1;
            if (!e->mayfly) send_keep_awake_state(e);
        }
        service_sessions_linked(e);
        service_keep_awake(e);
        // Forward anything the off-loop workers produced (tool scan results,
        // preview chunks). Never blocks; sending stays on this thread.
        bridge_jobs_poll(&e->jobs, monotonic_ms(), jobs_frame_cb, jobs_done_cb, e);
        maybe_self_update(e);
        // Liveness watchdog: catch a half-open socket the kernel never EOFs
        // (e.g. surviving a hibernation, where last_recv_ms suddenly looks far
        // in the past on wake). PING after WS_PING_IDLE_MS, presume dead after
        // WS_DEAD_MS. ws_check_liveness no-ops until the handshake seeds the clock.
        if (ws_check_liveness(&e->ws, WS_PING_IDLE_MS, WS_DEAD_MS)) {
            fail(e, "%s", e->ws.err[0] ? e->ws.err : "connection liveness check failed");
            break;
        }
        // Drain any send queue produced by service_sessions / handle_command
        // (or the watchdog PING above).
        if (ws_want_write(&e->ws) && ws_io_out(&e->ws) < 0) { fail(e, "%s", e->ws.err); break; }
    }
    cdp_local_backend(NULL, NULL);
    free(pfds);
    // No backend ⇒ nobody can see or Stop the task: don't hold the machine
    // awake through an outage. The next connected tick re-takes it if needed.
    if (keep_awake_release()) fprintf(stderr, "keep-awake: released (disconnected)\n");
    // Workers outlive nothing: their requestIds die with this connection.
    bridge_jobs_shutdown(&e->jobs);
    ws_close(&e->ws);
    noise_ws_wipe(&e->noise);
    return e->rc;
}

// ── Args / env ──────────────────────────────────────────────────────────────

static int parse_pubkey_hex(const char *hex, uint8_t out[32]) {
    if (!hex || strlen(hex) != 64) return -1;
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (sscanf(hex + i * 2, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return 0;
}

// Resolve concurrent-session cap from BRIDGE_MAX_SESSIONS, clamped to a
// sane range. Intentionally undocumented in --help; tune for heavy users.
static int resolve_max_sessions(void) {
    const char *s = getenv("BRIDGE_MAX_SESSIONS");
    if (!s || !*s) return DEFAULT_MAX_SESSIONS;
    int v = atoi(s);
    if (v < 1) v = 1;
    if (v > 4096) v = 4096;  // hard upper bound — fd/RAM ceiling well before this
    return v;
}

// Best-effort: raise RLIMIT_NOFILE's soft limit toward `want` (capped at the
// hard limit). Any process is allowed to do this without privileges; only
// raising the hard limit needs CAP_SYS_RESOURCE. Failure is logged but not
// fatal — the existing limit may already be sufficient.
static void bump_fd_limit(int want) {
#ifndef _WIN32
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return;
    rlim_t target = (rlim_t)want;
    if (rl.rlim_cur >= target) return;
    rlim_t cap = rl.rlim_max == RLIM_INFINITY ? target : rl.rlim_max;
    rl.rlim_cur = target < cap ? target : cap;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0)
        fprintf(stderr, "warn: could not raise RLIMIT_NOFILE to %d (have %lu): %s\n",
                want, (unsigned long)rl.rlim_cur, strerror(errno));
#else
    (void)want;
#endif
}

// Acquire an exclusive per-device lock so two bridge processes can't race
// for the same backend session slot. The OS releases it on exit (process
// death, kill, segfault, …) so there's no stale-lock cleanup to maintain.
// Returns 0 on success, -1 if another process holds it.
#define BRIDGE_SERVED_BY_OTHER_APP "served by another app"   // the app matches this line
#ifdef _WIN32
// Windows: a named mutex is the flock equivalent — the kernel destroys the
// object when the last handle closes, including on abnormal termination, so
// there's nothing to clean up after a kill/crash.
//
// "Global\" (not "Local\"): Local is per-logon-session, so a bridge in a
// console session and one in an RDP session would see different namespaces and
// both start — the exact flap this guard exists to prevent. A named mutex in
// Global needs no privilege (SeCreateGlobalPrivilege only gates file-mapping
// and symlink objects).
//
// Scope this actually guarantees: all logon sessions of the *same* user — which
// is the reported bug (the -Service scheduled task plus a manual terminal run).
// Across *different* users it degrades to best-effort: the other user's mutex
// carries a default SD, so CreateMutexA returns NULL/ACCESS_DENIED and we
// proceed rather than refuse. Treating ACCESS_DENIED as "already running" would
// hand any local user a trivial way to squat the name and keep the bridge down,
// which is worse than the flap it would prevent. Fail-open matches POSIX, where
// the lock file lives in the user's own config dir and is likewise per-user.
//
// bInitialOwner=FALSE: the lock is the object's existence, not its ownership,
// so there's no reason to take ownership and inherit abandoned-mutex semantics.

// Owner-pid sidecar file. The mutex proves "someone is running"; the pid file
// says WHO, so --kill can address it. Only ever read while the mutex is held by
// a live process, so the pid can't be stale (the kernel destroys the mutex on
// any process death, making acquire succeed and skip the kill entirely).
static int device_pid_path(const char *device_id, char *buf, size_t cap) {
    char cfg[1024];
    if (login_config_path(cfg, sizeof cfg) < 0) return -1;
    char *slash = strrchr(cfg, '\\');
    if (!slash) slash = strrchr(cfg, '/');
    if (!slash) return -1;
    *slash = '\0';
    snprintf(buf, cap, "%s\\bridge-%s.pid", cfg, device_id);
    return 0;
}

static void device_lock_write_pid(const char *device_id) {
    char path[1280];
    if (device_pid_path(device_id, path, sizeof path) < 0) return;
    FILE *f = fopen(path, "w");
    if (!f) return;
    fprintf(f, "%lu\n", (unsigned long)GetCurrentProcessId());
    fclose(f);
}

static long device_lock_owner_pid(const char *device_id) {
    char path[1280];
    if (device_pid_path(device_id, path, sizeof path) < 0) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long pid = 0;
    if (fscanf(f, "%ld", &pid) != 1) pid = 0;
    fclose(f);
    return pid;
}

static void device_lock_kill_owner(long pid) {
    HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)pid);
    if (!h) return;
    TerminateProcess(h, 1);
    WaitForSingleObject(h, 5000);
    CloseHandle(h);
}
static long device_lock_owner_app(const char *device_id, long pid) { (void)device_id; (void)pid; return 0; }   // --kill replaces as before

static int acquire_device_lock(const char *device_id) {
    for (const char *p = device_id; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') return 0;
    }
    char name[256];
    // Backslash is the namespace separator and is illegal in the rest of the
    // name — device_id is validated above, so this can't inject one.
    snprintf(name, sizeof name, "Global\\todoforai-bridge-%s", device_id);
    HANDLE h = CreateMutexA(NULL, FALSE, name);
    // GetLastError must be read before any other Win32 call can clobber it.
    DWORD err = GetLastError();
    // No handle at all ⇒ locking unavailable (another user holds the name, or
    // policy denies it); best-effort proceed, like a failed open() on POSIX.
    if (!h) {
        fprintf(stderr, "warn: could not create device lock (win32 error %lu); "
                        "duplicate-instance detection is off\n", (unsigned long)err);
        return 0;
    }
    if (err == ERROR_ALREADY_EXISTS) { CloseHandle(h); return -1; }
    device_lock_write_pid(device_id);
    // Intentionally leak the handle — the kernel releases it on process exit.
    return 0;
}
#else
// The app that spawned us (TODOFORAI_SUPERVISOR=app), recorded in the lock file after our pid.
static long own_app_pid(void) {
    const char *sup = getenv("TODOFORAI_SUPERVISOR");
    return sup && !strcmp(sup, "app") ? (long)getppid() : 0;
}
static int device_lock_path(const char *device_id, char *buf, size_t cap) {
    char cfg[1024];
    if (login_config_path(cfg, sizeof cfg) < 0) return -1;  // no $HOME
    // Strip "/credentials.json" to get the config dir, then build lock path.
    char *slash = strrchr(cfg, '/');
    if (!slash) return -1;
    *slash = '\0';
    snprintf(buf, cap, "%s/bridge-%s.lock", cfg, device_id);
    return 0;
}

static int acquire_device_lock(const char *device_id) {
    // device_id is backend-issued `dev_<hex>`; refuse anything that could
    // escape the config dir if the creds file was hand-edited.
    for (const char *p = device_id; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '_' && *p != '-') return 0;
    }
    char lock_path[1280];
    if (device_lock_path(device_id, lock_path, sizeof lock_path) < 0) return 0;
    int fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return 0;  // best-effort; don't block startup on FS errors
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        // EWOULDBLOCK is the only "someone else holds it" signal. Anything
        // else means locking is unavailable on this kernel/fs (minimal
        // Firecracker guests return ENOSYS; some FSes return ENOLCK/
        // EOPNOTSUPP) — treat as best-effort and proceed, exactly like an
        // open() failure. Without this, a non-flock fs would falsely report
        // "another bridge running" and the sandbox /init would kernel-panic.
        if (errno != EWOULDBLOCK) { close(fd); return 0; }
        close(fd);
        return -1;
    }
    // The holder's pid, so a `--kill` can address it. Safe to trust: this
    // is only read while the flock is HELD, and a held flock means the writer
    // is still alive (the kernel drops it on any process death).
    char pidbuf[48];
    int n = snprintf(pidbuf, sizeof pidbuf, "%ld %ld\n", (long)getpid(), own_app_pid());
    if (ftruncate(fd, 0) == 0) { ssize_t w = write(fd, pidbuf, (size_t)n); (void)w; }
    // Intentionally leak fd — kernel releases the lock on process exit.
    return 0;
}

static long device_lock_owner_pid(const char *device_id) {
    char lock_path[1280];
    if (device_lock_path(device_id, lock_path, sizeof lock_path) < 0) return 0;
    FILE *f = fopen(lock_path, "r");
    if (!f) return 0;
    long pid = 0;
    if (fscanf(f, "%ld", &pid) != 1) pid = 0;
    fclose(f);
    return pid;
}

static void device_lock_kill_owner(long pid) {
    kill((pid_t)pid, SIGTERM);
}

static long parent_of(long pid) {
#if defined(__linux__)
    char path[64], buf[512];
    snprintf(path, sizeof path, "/proc/%ld/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long ppid = 0;
    if (fgets(buf, sizeof buf, f)) { const char *e = strrchr(buf, ')'); if (!e || sscanf(e + 1, " %*c %ld", &ppid) != 1) ppid = 0; }
    fclose(f);
    return ppid;
#elif defined(__APPLE__)
    struct proc_bsdinfo bi;
    return proc_pidinfo((int)pid, PROC_PIDTBSDINFO, 0, &bi, sizeof bi) == (int)sizeof bi ? (long)bi.pbi_ppid : 0;
#else
    (void)pid; return 0;
#endif
}
// Two app windows (two profiles) both start their bridge with --kill and used to replace each
// other's bridge, and the agents under it, every minute. The holder's app pid -> refuse, when we
// are app-run too, the holder still has the app it recorded as parent (an orphan of a crashed app
// gets a new parent) and that app is not ours (our own reload's leftover is replaced).
static long device_lock_owner_app(const char *device_id, long pid) {
    char lock_path[1280];
    long holder = 0, app = 0;
    if (!own_app_pid() || device_lock_path(device_id, lock_path, sizeof lock_path) < 0) return 0;
    FILE *f = fopen(lock_path, "r");
    if (!f) return 0;
    if (fscanf(f, "%ld %ld", &holder, &app) != 2) app = 0;
    fclose(f);
    return holder == pid && app > 1 && app != (long)getppid() && parent_of(pid) == app ? app : 0;
}

// A bridge stopped by `--kill` (the desktop app, another terminal) used to
// vanish with just "Terminated": say which process sent it, then die exactly
// as before. Only pid + process name — never argv, which can hold a token.
// Async-signal-safe only: open/read/write/signal/raise.
static void on_sigterm(int sig, siginfo_t *si, void *ctx) {
    (void)ctx;
    signal(SIGPIPE, SIG_IGN);   // a closed stderr pipe must not change how we die
    char pid[24], *d = pid + sizeof pid;
    *--d = '\0';
    long v = si->si_pid > 0 ? si->si_pid : 0;
    do *--d = (char)('0' + v % 10); while (v /= 10);
    char msg[128] = "\nStopped: SIGTERM from pid ";
    size_t n = strlen(msg), l = strlen(d);
    memcpy(msg + n, d, l); n += l;
#ifdef __linux__
    char path[48] = "/proc/";
    memcpy(path + 6, d, l);
    memcpy(path + 6 + l, "/comm", 6);
    int fd = si->si_pid > 0 ? open(path, O_RDONLY) : -1;
    if (fd >= 0) {
        msg[n++] = ' ';
        ssize_t r = read(fd, msg + n, 17);   // comm: ≤15 chars + '\n'; msg has room
        close(fd);
        if (r > 0) n += (size_t)r - (msg[n + r - 1] == '\n');
    }
#endif
    msg[n++] = '\n';
    ssize_t w = write(STDERR_FILENO, msg, n); (void)w;
    signal(sig, SIG_DFL);
    raise(sig);
}

// Before the lock publishes our pid, so a `--kill` can never beat it. Leaves a
// SIGTERM disposition someone else chose (ignored, embedder's handler) alone.
static void install_sigterm_note(void) {
    struct sigaction old;
    if (sigaction(SIGTERM, NULL, &old) != 0 || old.sa_handler != SIG_DFL) return;
    struct sigaction sa = { .sa_sigaction = on_sigterm, .sa_flags = SA_SIGINFO | SA_RESETHAND };
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
}
#endif

static void lock_sleep_100ms(void) {
#ifdef _WIN32
    Sleep(100);
#else
    usleep(100 * 1000);
#endif
}

// `--kill`: stop whoever holds the device lock, then take it. The polling
// re-acquire (rather than waitpid) is because the holder is NOT our child —
// it's a previous app instance, a systemd unit, a manual terminal run. The OS
// releases the lock on the holder's death, so acquire succeeding IS the proof
// that it's gone.
static int device_lock_kill_existing(const char *device_id) {
    long pid = device_lock_owner_pid(device_id);
    if (pid <= 1) return -1;  // no owner recorded — refuse to guess
    long app = device_lock_owner_app(device_id, pid);
    if (app) {
        fprintf(stderr, "%s: another TODOforAI app window (pid %ld) already runs this computer's bridge (pid %ld); "
                        "this window starts no second one.\n", BRIDGE_SERVED_BY_OTHER_APP, app, pid);
        return -2;
    }
    fprintf(stderr, "kill: stopping existing bridge (pid %ld) for device %.8s…\n",
            pid, device_id);
    device_lock_kill_owner(pid);
    for (int i = 0; i < 50; i++) {           // up to 5s for a graceful exit
        if (acquire_device_lock(device_id) == 0) return 0;
        lock_sleep_100ms();
    }
#ifndef _WIN32
    kill((pid_t)pid, SIGKILL);               // Windows TerminateProcess is already hard
#endif
    for (int i = 0; i < 20; i++) {           // up to 2s post-SIGKILL
        if (acquire_device_lock(device_id) == 0) return 0;
        lock_sleep_100ms();
    }
    return -1;
}

int bridge_main(int argc, char **argv) {
    // Off-loop worker: dispatch first and hard-return, so a worker can never
    // fall through into daemon startup. Hidden from --help; not a user command.
    if (argc >= 3 && strcmp(argv[1], "__job") == 0) return cmd_job_worker(argv[2]);
    if (argc >= 2 && strcmp(argv[1], "__live") == 0) return cmd_live(argc - 1, argv + 1);
    if (argc >= 2 && strcmp(argv[1], "__adb") == 0) return cmd_adb(argc - 1, argv + 1);
    if (argc >= 3 && strcmp(argv[1], "__cli") == 0 && bridge_cli_builtin(argv[2])) return cmd_cli(argv[2], argc - 2, argv + 2);
#ifdef _WIN32
    if (argc >= 2 && strcmp(argv[1], "__detach") == 0) return bridge_pty_detach_main(argc - 2, argv + 2);
    if (argc >= 2 && strcmp(argv[1], "__cat") == 0) return cmd_cat(argc - 1, argv + 1);
    if (argc >= 2 && strcmp(argv[1], "__skill") == 0) return cmd_skill(argc - 1, argv + 1);
#else
    {   // Invoked through the tfa-cat symlink (busybox-style).
        const char *a0 = argc ? strrchr(argv[0], '/') : NULL;
        a0 = a0 ? a0 + 1 : (argc ? argv[0] : "");
        if (strcmp(a0, "tfa-cat") == 0) return cmd_cat(argc, argv);
        if (strcmp(a0, "tfa-skill") == 0) return cmd_skill(argc, argv);
        if (strcmp(a0, "tfa-acp") == 0) return cmd_acp(argc, argv);
        if (strcmp(a0, "adb") == 0) return cmd_adb(argc, argv);
        if (bridge_cli_builtin(a0)) return cmd_cli(a0, argc, argv);
    }
#endif
    // Resolve our own path while argv0 and the cwd are still trustworthy.
    bridge_jobs_init_self(argv[0]);

    // Subcommand dispatch before option parsing so `bridge login -h` works.
    if (argc >= 2 && strcmp(argv[1], "login") == 0) {
        int rc = cmd_login(argc - 1, argv + 1);
        if (rc == CMD_RC_HELP) return 0;
        if (rc != 0) return rc;
        argc = 1;   // fall through into daemon
    }
    if (argc >= 2 && strcmp(argv[1], "logout") == 0) {
        return cmd_logout(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "enroll") == 0) {
        return cmd_enroll(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "whoami") == 0) {
        return cmd_whoami(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "config") == 0) {
        return cmd_config(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "policy") == 0) {
        return cmd_policy(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "trust") == 0) {
        if (argc >= 3 && strcmp(argv[2], "pair") == 0) return cmd_trust_pair(argc - 2, argv + 2);
        return cmd_trust(argc - 1, argv + 1);
    }
    // `--update` is accepted as an alias: it's the first thing people try.
    if (argc >= 2 && (strcmp(argv[1], "update") == 0 || strcmp(argv[1], "--update") == 0)) {
        return cmd_update(argc - 1, argv + 1);
    }
    if (argc >= 2 && (strcmp(argv[1], "--version") == 0 || strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "version") == 0)) {
        printf("%s\n", BRIDGE_VERSION);
        return 0;
    }

    const char *host = NULL, *port_s = NULL, *profile = NULL;
    int kill_existing = 0;
    const char *mayfly_todo_id = NULL;
    const char *mayfly_workspace = NULL;
    const char *session_token = NULL;
    ko_longopt_t longopts[] = {
        { "help",          ko_no_argument,       'h' },
        { "host",          ko_required_argument, 'H' },
        { "port",          ko_required_argument, 'p' },
        { "profile",       ko_required_argument, 'P' },
        { "kill",          ko_no_argument,       'K' },
        { "mayfly",        ko_required_argument, 'M' },
        { "workspace",     ko_required_argument, 'W' },
        { "session-token", ko_required_argument, 'A' },
        { 0, 0, 0 }
    };
    ketopt_t opt = KETOPT_INIT;
    int c;
    while ((c = ketopt(&opt, argc, argv, 1, "hH:p:P:A:", longopts)) >= 0) {
        if      (c == 'h') { print_help(); return 0; }
        else if (c == 'H') host = opt.arg;
        else if (c == 'p') port_s = opt.arg;
        else if (c == 'P') profile = opt.arg;
        else if (c == 'K') kill_existing = 1;
        else if (c == 'M') mayfly_todo_id = opt.arg;
        else if (c == 'W') mayfly_workspace = opt.arg;
        else if (c == 'A') session_token = opt.arg;
        else cli_parse_error("todoforai-bridge", USAGE_MAIN, argc, argv, &opt, c);
    }
    // Env fallback keeps the token out of argv (visible in `ps`); the spawning
    // CLI prefers it over the flag.
    //
    // Copy it out and scrub the variable immediately: PTYs inherit this
    // process's environment, so leaving it there would hand this token to every
    // command the agent runs (`env`, /proc/<pid>/environ, …). It is already
    // narrow — one todo, minutes, inert on the REST API — but the shells have
    // their own token and no reason to see this one. The user's durable API key
    // never reaches this process at all; the CLI trades it for this token first.
    static char session_token_buf[256];
    int session_token_from_env = 0;
    if (!session_token && mayfly_todo_id) {
        const char *envk = getenv("TODOFORAI_MAYFLY_TOKEN");
        if (envk && envk[0]) {
            session_token_from_env = 1;
            if (strlen(envk) < sizeof session_token_buf) {
                snprintf(session_token_buf, sizeof session_token_buf, "%s", envk);
                session_token = session_token_buf;
            }
        }
    }
    // Scrub the mayfly token, and defensively the durable-key variables too: a
    // caller that exports its API key (CI does) would otherwise leak it into
    // every PTY. tfa-cli strips these before spawning us, so this is belt and
    // braces — it also covers a hand-run bridge.
    //
    // The NODE_* entries are our parent's private IPC wiring, not ours. A
    // process manager that speaks to its children over a pipe (PM2, npm, a
    // Node supervisor) exports NODE_CHANNEL_FD=<fd>; inherited by every tool
    // we spawn, each Node CLI then claims that fd as its own IPC channel and
    // aborts (SIGABRT, exit 134) — *after* printing correct output. That read
    // as "the tool failed", so a perfectly signed-in CLI (zele) rendered
    // "Sign in" in the UI. The bridge is not a Node child; the variable is
    // meaningless here and harmful downstream.
    static const char *const scrub_env[] = {
        "TODOFORAI_MAYFLY_TOKEN", "TODOFORAI_MAYFLY_API_KEY", "TODOFORAI_API_TOKEN",
        "TODO4AI_MAYFLY_TOKEN",   "TODO4AI_MAYFLY_API_KEY",   "TODO4AI_API_TOKEN",
        "NODE_CHANNEL_FD",        "NODE_CHANNEL_SERIALIZATION_MODE",
        // An enclosing bridge's identity: never inherit it (a mayfly must not
        // look like the host device; the daemon picks its profile from flags).
        "TODOFORAI_PROFILE",      "TODOFORAI_DEVICE_ID",
    };
    for (size_t i = 0; i < sizeof scrub_env / sizeof *scrub_env; i++) {
#ifdef _WIN32
        char buf[64]; snprintf(buf, sizeof buf, "%s=", scrub_env[i]); _putenv(buf);
#else
        unsetenv(scrub_env[i]);
#endif
    }
    // Present but unusable: fail rather than silently authenticating as this
    // host's persistent device — the caller asked for a token-authed session.
    if (session_token_from_env && !session_token) {
        fprintf(stderr, "error: TODOFORAI_MAYFLY_TOKEN is too long (max %zu bytes).\n", sizeof session_token_buf - 1);
        return 2;
    }
    // --session-token is only meaningful for ephemeral mayfly sessions; the
    // persistent daemon must keep its device identity (login flow).
    if (session_token && !mayfly_todo_id) {
        fprintf(stderr, "error: --session-token requires --mayfly.\n");
        return 2;
    }
    // Select the credential profile before any load (env is last resort).
    // When --host points at a local/dev backend but no --profile was given,
    // default to the "dev" profile instead of "default": dev creds are minted
    // against the local backend (own device id/secret + TOFU'd pubkey), so the
    // prod-pinned default profile would otherwise fail the Noise handshake.
    if (bridge_select_profile(profile, host) < 0) return 2;

    // Load saved device credentials from `bridge login`
    login_credentials_t saved_creds;
    memset(&saved_creds, 0, sizeof(saved_creds));
    (void)login_load_credentials(&saved_creds);

    // No creds → run login inline, then fall through to daemon.
    // Sandbox/systemd setups pre-provision via `login --token` and skip this.
    // Login-less mayfly (--session-token) needs no device identity at all: the
    // token authenticates the auth frame directly, so never trigger login.
    if (!session_token && (!saved_creds.device_id[0] || !saved_creds.device_secret[0])) {
        fprintf(stderr, "No device credentials found. Starting login...\n\n");
        // Forward --host only; --port here is BRIDGE_PORT (HTTP/WS), not Noise.
        int rc = bridge_login_run(NULL, NULL, host, NULL);
        if (rc != 0) return rc;
        if (login_load_credentials(&saved_creds) < 0
            || !saved_creds.device_id[0] || !saved_creds.device_secret[0]) {
            fprintf(stderr, "error: login completed but no credentials saved.\n");
            return 1;
        }
    }

    // Precedence: --host flag → saved profile creds → env → prod default.
    if (!host && saved_creds.backend_host[0]) host = saved_creds.backend_host;
    if (!host) host = getenv("NOISE_BACKEND_HOST");
    if (!host) host = DEFAULT_HOST;

    if (!port_s) port_s = getenv("BRIDGE_PORT"); // bridge HTTP/WS port (not Noise)
    uint16_t port = DEFAULT_PORT;
    if (port_s) {
        int p = atoi(port_s);
        if (p > 0 && p <= 65535) port = (uint16_t)p;
    } else if (strcmp(host, "localhost") == 0 || strcmp(host, "127.0.0.1") == 0
            || strcmp(host, "::1") == 0       || strcmp(host, "[::1]") == 0) {
        port = 4000; // dev default: bun listens directly (no nginx)
    }

    // The Noise pubkey was pinned during `login` (TOFU on the NX handshake).
    // No flag, no env, no hardcoded default — just what we learned on day one.
    // Login-less mayfly has no stored pin (and no credentials at all): fall
    // back to TOFU on this connection — the same trust profile `login --token`
    // has on its first connect. What TOFU exposes here is only the scoped
    // session token (minutes, one todo), never the durable API key, which by
    // design never reaches this process. Prefer a stored pin when one exists.
    uint8_t server_pubkey[32];
    int have_pubkey = 0;
    if (saved_creds.backend_pubkey[0]) {
        if (parse_pubkey_hex(saved_creds.backend_pubkey, server_pubkey) == 0) have_pubkey = 1;
        else if (!session_token) {
            fprintf(stderr, "error: stored backend pubkey is corrupt (re-run `todoforai-bridge login`).\n");
            return 1;
        }
    }
    if (!have_pubkey && !session_token) {
        fprintf(stderr,
            "error: credentials are missing the backend pubkey.\n"
            "Run `todoforai-bridge logout && todoforai-bridge login` to refresh.\n");
        return 1;
    }

    // Refuse to start if another bridge process on this machine is already
    // running for the same device. Without this, two bridges flap-loop kicking
    // each other off the server (close code 4000) every ~1s.
    // With --kill the newcomer wins: stop the holder, take the lock.
    // Mayfly sessions skip the lock entirely: they register backend-side under
    // a fresh id, so they coexist with the normal bridge for this device.
#ifndef _WIN32
    if (!mayfly_todo_id) install_sigterm_note();
#endif
    int kill_result = 0;
    if (!mayfly_todo_id && acquire_device_lock(saved_creds.device_id) < 0
        && (!kill_existing || (kill_result = device_lock_kill_existing(saved_creds.device_id)) < 0)) {
        if (kill_result == -2) return 3;   // said why above; the app shows it, nothing to kill
        // The pid file is best-effort: it's missing or unparsable when the
        // holder was killed mid-write, and on Windows another process can see
        // the mutex before the sidecar exists. `pid <= 1` therefore means "not
        // known", never a pid to act on — printing `kill 0` would tell the user
        // to signal their own process group. Same threshold device_lock_kill_
        // existing() refuses to guess on.
        long holder = device_lock_owner_pid(saved_creds.device_id);
        fprintf(stderr,
            "error: another todoforai-bridge is already running for device %.8s… (%s, profile %s).\n",
            saved_creds.device_id, saved_creds.device_name, login_get_profile());
        if (holder > 1) {
#ifdef _WIN32
            fprintf(stderr, "       It is pid %ld — stop it (Task Manager, or\n"
                            "       `Stop-ScheduledTask -TaskName 'TODOforAI Bridge'`).\n", holder);
#else
            fprintf(stderr, "       It is pid %ld — stop it (`kill %ld`).\n", holder, holder);
#endif
        } else {
#ifdef _WIN32
            fprintf(stderr, "       Its pid could not be read; find it in Task Manager.\n");
#else
            fprintf(stderr, "       Its pid could not be read; find it with `pgrep -af todoforai-bridge`.\n");
#endif
        }
        fprintf(stderr, "       Or start with --kill to replace it (only that pid is killed,\n"
                        "       other profiles keep running).\n");
        return 1;
    }

    // Show 8-char device id prefix so the trailing "..." reads as "connecting…"
    // rather than "id truncated". Full id is in ~/.config/todoforai/credentials.json.
    cmdlog_init();
    fprintf(stderr, "Connecting to %s:%u (device: %.8s…, bridge %s) ...\n",
            host, (unsigned)port, saved_creds.device_id, BRIDGE_VERSION);
#ifndef _WIN32
    bridge_link_tool(bridge_jobs_self_path(), "tools/bin", "tfa-cat", 1);   // on PATH for every RUN
    bridge_link_tool(bridge_jobs_self_path(), "tools/bin", "tfa-skill", 1);
    bridge_link_tool(bridge_jobs_self_path(), "tools/bin", "tfa-acp", 1);
    bridge_link_tool(bridge_jobs_self_path(), "tools/bin", "adb", 0);       // phones by name; else the real adb
    // Built-in tfa-* CLIs run the deployed backend's code, so they are always current:
    // agent shells get them from bin/shims (first on their PATH), ahead of any stale
    // npm package; tools/bin keeps them on a plain PATH unless the machine has its own.
    for (int i = 0; BRIDGE_CLI_NAMES[i]; i++) {
        bridge_link_tool(bridge_jobs_self_path(), "bin/shims", BRIDGE_CLI_NAMES[i], 1);
        bridge_link_tool(bridge_jobs_self_path(), "tools/bin", BRIDGE_CLI_NAMES[i], 0);
    }
#endif
    bridge_policy_load();
    bg_task_reap_old();   // also creates ~/.todoforai/tasks before the jail grants it
    sweep_run_dir();
    if (g_policy.active && g_policy.broken)
        fprintf(stderr, "policy: %s is UNUSABLE (%s) — denying all paths and shells until fixed\n",
                g_policy.path, g_policy.err);
    else if (g_policy.active)
        fprintf(stderr, "policy: %d workspace(s) from %s (jail %s)\n",
                g_policy.n, g_policy.path, g_policy.jail ? "on" : "off");
    bridge_grant_load();
    if (bridge_grant_err()[0])
        fprintf(stderr, "grant: %s is UNUSABLE (%s) — refusing backend requests until fixed\n",
                bridge_grant_path(), bridge_grant_err());
    else if (bridge_grant_mode() != GRANT_OFF)
        fprintf(stderr, "grant: trusted keys from %s (mode %s)\n", bridge_grant_path(),
                bridge_grant_mode() == GRANT_ENFORCE ? "enforce" : "log");
    g_max_sessions = resolve_max_sessions();
    // Each session needs a master fd + a few transient pipes in the child
    // spawn path. Add headroom for the bridge's own fds (ws, stdio, etc.).
    bump_fd_limit(g_max_sessions + PTY_POOL_MAX + 64);

    edge_t *e = calloc(1, sizeof(*e));
    if (!e) return 1;
    e->sessions = calloc((size_t)g_max_sessions, sizeof(*e->sessions));
    if (!e->sessions) { free(e); return 1; }
    e->user_email = saved_creds.user_email;  // safe: saved_creds outlives the run loop
    // Mayfly sessions are invisible to the UI; only the persistent daemon
    // answers "which device is this machine".
    e->identity_fd = WS_INVALID_FD;  // opened in run(), after e->mayfly is known
    adb_relay_init(&e->adb, adb_send_cb, adb_busy_cb, e);
    preview_ws_init(&e->preview_ws, adb_send_cb, adb_busy_cb, e);
    preview_tcp_init(&e->preview_tcp, adb_send_cb, adb_busy_cb, e);
    shell_relay_init(&e->shell, adb_send_cb, adb_busy_cb, shell_ready_cb, e);
    e->shell.local = local_run_cb;
    bridge_identity_server_set_adb_hook(adb_hook_cb, adb_last_error_cb, adb_forget_cb, e);
    cdp_local_init(cdpl_grant_cb);
    bridge_identity_server_set_cdp_hook(cdp_local_accept);
    e->session_token = session_token;        // login-less mayfly auth (NULL otherwise)
    if (mayfly_todo_id) {
        // Todo ids are CLI-minted uuids (enforced server-side too); reject
        // anything else so a typo'd flag fails here instead of as a server
        // auth error.
        if (!is_valid_uuid(mayfly_todo_id, strlen(mayfly_todo_id))) {
            fprintf(stderr, "error: --mayfly requires a uuid todo id.\n");
            free(e->sessions); free(e);
            return 1;
        }
        e->mayfly = 1;
        uint8_t lease[16];
        if (noise_random(lease, sizeof lease) != 0) { fprintf(stderr, "error: no randomness for the mayfly lease.\n"); free(e->sessions); free(e); return 1; }
        for (size_t i = 0; i < sizeof lease; i++) snprintf(e->mayfly_lease + 2 * i, 3, "%02x", lease[i]);
#ifndef _WIN32
        // Only when actually spawned by something (a hand-run bridge from a
        // shell would otherwise die with the shell — that's the same contract).
        e->mayfly_parent_pid = getppid() > 1 ? (long)getppid() : 0;
#endif
        snprintf(e->mayfly_todo_id, sizeof e->mayfly_todo_id, "%s", mayfly_todo_id);
        // Workspace root: --workspace flag, else the invoking cwd — the
        // spawning CLI runs from the task's repo, so "." is the contract.
        if (mayfly_workspace) {
            if (strlen(mayfly_workspace) >= sizeof e->mayfly_workspace) {
                fprintf(stderr, "error: --workspace path too long (max %zu bytes).\n",
                        sizeof e->mayfly_workspace - 1);
                free(e->sessions); free(e);
                return 1;
            }
            snprintf(e->mayfly_workspace, sizeof e->mayfly_workspace, "%s", mayfly_workspace);
        } else {
#ifdef _WIN32
            if (!_getcwd(e->mayfly_workspace, sizeof e->mayfly_workspace))
#else
            if (!getcwd(e->mayfly_workspace, sizeof e->mayfly_workspace))
#endif
            {
                fprintf(stderr, "error: --mayfly could not resolve cwd (pass --workspace).\n");
                free(e->sessions); free(e);
                return 1;
            }
        }
        fprintf(stderr, "mayfly session for todo %s (workspace: %s)\n", e->mayfly_todo_id, e->mayfly_workspace);
    }

    // Native cloud SSH: only the persistent daemon with a pinned backend key,
    // no device policy (the policy confines the backend to workspaces; ~/.ssh
    // is outside them), POSIX with OpenSSH installed. Opt out with
    // TODOFORAI_CLOUD_SSH=0.
    {
        const char *cs = getenv("TODOFORAI_CLOUD_SSH");
        e->cloud_ssh = !mayfly_todo_id && have_pubkey && !g_policy.active &&
                       !(cs && strcmp(cs, "0") == 0) && cloud_ssh_supported();
        g_identity_cloud_ssh = e->cloud_ssh;
    }

    if (!g_policy.broken) {
        // Pre-warmed one-shot shells (pty_pool.h). Same init line a cold
        // one-shot gets, so an adopted shell is indistinguishable at its prompt.
        char init_line[BRIDGE_PTY_INIT_CAP];
        size_t in_n = build_init_line(init_line, sizeof init_line);
        pty_pool_init(DEFAULT_SHELL, init_line, in_n);
    }

    // Reconnect loop. PTY sessions survive across reconnects; in-flight RPCs
    // are rejected by handleClose, not replayed.
    const int max_attempts_pre_auth  = 20;   // ~2 min  — surfaces setup mistakes
    const int max_attempts_post_auth = 2000; // ~4.5 h at the 8s cap — rides out server outages
    int attempt = 0;
    int ever_authenticated = 0;
    int relogin_hint_shown = 0;  // print the manual-recovery hint once per 4401 streak
    char last_err_shown[sizeof e->err_msg] = {0};
    int rc;
    for (;;) {
        rc = run(e, saved_creds.device_id, saved_creds.device_secret,
                 host, port, DEFAULT_PATH, have_pubkey ? server_pubkey : NULL);
        if (rc == 0) break;

        int was_authenticated = e->auth_confirmed;  // server-confirmed, not merely "auth frame sent"
        if (was_authenticated) ever_authenticated = 1;

        if (e->got_close_frame) {
            const char *reason = e->close_reason[0] ? e->close_reason : "(no reason)";
            fprintf(stderr, "Disconnected by server (code=%u): %s.\n", e->close_code, reason);
            last_err_shown[0] = '\0';
        } else {
            const char *msg = e->err_msg[0] ? e->err_msg : "(no diagnostic — please report)";
            if (strcmp(msg, last_err_shown) != 0) {
                fprintf(stderr, "Connection failed: %s.\n", msg);
                snprintf(last_err_shown, sizeof last_err_shown, "%s", msg);
            }
        }

        // 4403: the server rejected our mayfly session token. Unlike a 4401
        // there is nothing to self-heal — no credentials.json to reload, no
        // rotation to pick up, and only the CLI (which holds the API key) can
        // mint another — so retrying just burns the CLI's readiness timeout and
        // reports a misleading "not ready" instead of the cause.
        if (e->got_close_frame && e->close_code == 4403) {
            fprintf(stderr, "error: mayfly session token rejected by server (expired?).\n");
            rc = 1;
            break;
        }
        int is_4401 = e->got_close_frame && e->close_code == 4401;
        if (is_4401) {
            // Server rejected our device credentials. This is NEVER a reason
            // to destroy local state: the rejection can be transient (backend
            // datastore restarted empty or behind, or a sibling process on
            // this host rotated the secret via re-enroll). Self-heal
            // NON-destructively:
            //   1. Re-read credentials.json — a sibling login may have written
            //      a rotated secret; pick it up and reconnect immediately.
            //   2. Otherwise keep our credentials and retry forever with
            //      capped backoff. If the device really was removed, a human
            //      runs `todoforai-bridge logout && todoforai-bridge login` in
            //      another shell and step 1
            //      picks up the new credentials on the next 4401 — no daemon
            //      restart, no interactive prompt on a headless box, and
            //      never a deleted credentials.json.
            login_credentials_t disk;
            int adopt = 0;
            if (login_load_credentials(&disk) == 0
                && disk.device_id[0] && disk.device_secret[0]
                && (strcmp(disk.device_id, saved_creds.device_id) != 0
                    || strcmp(disk.device_secret, saved_creds.device_secret) != 0)) {
                adopt = 1;
                // The per-device lock was taken for the original id. A changed
                // id means a different backend session slot — claim its lock
                // too before adopting, or another daemon already owns it and
                // we must not fight over the slot. (The old lock is simply
                // kept until exit; harmless.)
                if (strcmp(disk.device_id, saved_creds.device_id) != 0
                    && acquire_device_lock(disk.device_id) != 0) {
                    fprintf(stderr, "Credentials on disk are for device %.8s…, but another bridge "
                                    "already runs as it — not adopting.\n", disk.device_id);
                    adopt = 0;
                }
            }
            if (adopt) {
                fprintf(stderr, "Credentials changed on disk — reloading and reconnecting...\n");
                // Parse the (possibly new) pubkey into a scratch buffer first:
                // parse_pubkey_hex writes as it goes, so a half-bad value must
                // not clobber the known-good server_pubkey.
                uint8_t newkey[32];
                if (disk.backend_pubkey[0]) {
                    if (parse_pubkey_hex(disk.backend_pubkey, newkey) == 0)
                        memcpy(server_pubkey, newkey, sizeof newkey);
                    else
                        fprintf(stderr, "warning: bad backend pubkey in reloaded credentials; keeping previous.\n");
                }
                saved_creds = disk;  // e->user_email points into saved_creds (stable stack address)
                attempt = 0;
                relogin_hint_shown = 0;
                reset_connection_state(e);
                continue;
            }
            if (!relogin_hint_shown) {
                relogin_hint_shown = 1;
                // Name the active profile + resolved host on both commands: a
                // bare `logout` clears the prod default, and a bare `login`
                // re-derives the profile from the host.
                const char *pf = login_get_profile();
                fprintf(stderr,
                    "Device credentials rejected by server — keeping local credentials and retrying.\n"
                    "If this persists, run in another terminal:\n"
                    "  todoforai-bridge logout --profile %s && todoforai-bridge login --profile %s --host %s\n"
                    "this daemon will pick up the new credentials automatically.\n",
                    pf, pf, host);
            }
        }

        if (was_authenticated) { attempt = 0; relogin_hint_shown = 0; }  // healthy drop → fresh budget
        ++attempt;
        int max_attempts = ever_authenticated ? max_attempts_post_auth : max_attempts_pre_auth;
        if (is_4401) {
            // Never give up on 4401 — an outage of the backend's device store
            // must not strand an unattended machine. Pin the backoff at its
            // backoff ceiling instead of exhausting the attempt budget.
            if (attempt > 8) attempt = 8;
        } else if (attempt >= max_attempts) {
            fprintf(stderr, "Giving up after %d attempts.\n", max_attempts);
            break;
        }

        // Backoff: 1, then 2s for the first several retries so a routine
        // backend restart (down ~20s) is ridden out with tight polling, then
        // 4, then capped at 8s — a longer wait looks like "never reconnects"
        // to the user (e.g. after laptop sleep), and a retry is cheap.
        int delay = attempt <= 1 ? 1
                  : attempt <= 6 ? 2
                  : attempt >= 8 ? 8   // also avoids UB shifts at high attempt counts
                  :                1 << (attempt - 5);
        // ±20% jitter so a fleet doesn't reconnect in lockstep after a backend restart.
        uint16_t r = 0;
        noise_random((uint8_t *)&r, sizeof r);
        int delay_ms = delay * (800 + (int)(r % 401));  // 0.8..1.2 × delay, in ms
        fprintf(stderr, "Reconnecting in %.1fs (attempt %d/%d)...\n", delay_ms / 1000.0, attempt, max_attempts);
#ifdef _WIN32
        Sleep((DWORD)delay_ms);
#else
        // No SIGINT handler installed — default disposition terminates the
        // process during sleep(), which is the desired behavior for Ctrl+C.
        // A mayfly keeps watching its CLI across the wait (up to 8s) so an
        // orphan doesn't sit out a backend outage before noticing.
        // The loopback CDP mux (cdp_local.h) keeps serving meanwhile: local
        // agents must not hang on a backend outage — that is what it is for.
        for (int slept = 0; slept < delay_ms; slept += 100) {
            if (e->mayfly_parent_pid && (long)getppid() != e->mayfly_parent_pid) { rc = 0; goto done; }
            cdp_local_idle_serve(e->identity_fd, e->mayfly ? NULL : e->device_id, 100);
        }
#endif
        reset_connection_state(e);
    }
#ifndef _WIN32
done:
#endif
    for (int i = 0; i < g_max_sessions; i++) {
        if (e->sessions[i].active) bridge_pty_close(&e->sessions[i].pty);
        if (e->sessions[i].bg) bg_task_close(&e->sessions[i].bgt);
        unstage_wrapper_file(&e->sessions[i]);
    }
    pty_pool_shutdown();
    bridge_pty_reap_orphans(/*kill_now=*/1);   // no shell outlives the bridge
    adb_relay_close_all(&e->adb);
    preview_ws_close_all(&e->preview_ws);
    preview_tcp_close_all(&e->preview_tcp);
    shell_relay_close_all(&e->shell);
    bridge_identity_server_close(e->identity_fd);
    free(e->sessions);
    free(e);
    return rc == 0 ? 0 : 1;
}
