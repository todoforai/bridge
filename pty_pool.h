#ifndef BRIDGE_PTY_POOL_H
#define BRIDGE_PTY_POOL_H

// Pre-warmed one-shot shells.
//
// A worker starts independent shells without waiting for earlier ones to
// finish init. RUNs take only ready shells, never returning them to the pool.
// The pool starts empty. Each RUN sets the target to the cap for
// PTY_POOL_IDLE_MS; once that passes without a RUN, every spare is dropped.
// BRIDGE_SPARES lowers the cap (0 disables prewarming).

#include <stddef.h>
#include <stdint.h>
#include "pty.h"

#define PTY_POOL_MAX          10
#ifndef PTY_POOL_IDLE_MS      // tests shorten it
#  define PTY_POOL_IDLE_MS    (10 * 60 * 1000)   // also a spare's max age
#endif

// `shell` as passed to bridge_pty_spawn (NULL = platform default). `init`
// is the same init line a cold one-shot receives (echo/prompt suppression);
// the pool appends its own readiness marker. Call once before the loop.
void pty_pool_init(const char *shell, const char *init, size_t init_len);

// Hand out a ready spare. Returns 1 and fills *out (caller owns the pty),
// 0 when none is ready (caller spawns cold). Either way the RUN counts as
// use and warms the pool. Never blocks.
int pty_pool_take(bridge_pty_t *out);

// Kill + close every spare (process exit, policy reload).
void pty_pool_shutdown(void);

// POSIX wrapper prefix for an adopted shell: `cd -- '<cwd>' || exit 1; `
// (single quotes escaped). Returns bytes written, 0 if it doesn't fit.
size_t pty_pool_cd_prefix(const char *cwd, char *out, size_t cap);

// Introspection for tests/logging: current target, 0 when off or idle.
int pty_pool_target(void);
int pty_pool_ready_count(void);

#endif
