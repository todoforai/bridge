// Pre-warmed one-shot shells — see pty_pool.h for the why.

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _GNU_SOURCE

#include "pty_pool.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#  include <windows.h>
#else
#  include <pthread.h>
#endif

// Split-quoted so an echoing console (ConPTY/cmd) can't match its own input.
#define MARKER_CMD "printf '\\nSP''ARE_READY\\n'\n"
#define MARKER     "SPARE_READY"

// Byte-substring search: glibc has memmem, MSVC/mingw CRT does not. The scan
// is over ≤128 bytes of banner noise, so the naive loop is free.
static const char *find_bytes(const char *h, size_t hl, const char *n, size_t nl) {
    if (nl == 0) return h;
    for (size_t i = 0; i + nl <= hl; i++)
        if (h[i] == n[0] && memcmp(h + i, n, nl) == 0) return h + i;
    return NULL;
}

typedef struct {
    bridge_pty_t pty;
    int64_t      spawned_ms;
    int          live;         // slot holds a spawned shell
    int          ready;        // marker seen: parked at prompt
    char         rbuf[128];    // pre-marker bytes (shell banner noise)
    size_t       rlen;
} spare_t;

static spare_t     g_spares[PTY_POOL_MAX];
static int         g_target;
static const char *g_shell;
static char        g_init[BRIDGE_PTY_INIT_CAP + sizeof MARKER_CMD];
static size_t      g_init_len;

// Only handoff and accounting hold the lock. Never spawn or close under it.
static int stopping;
#ifdef _WIN32
static HANDLE worker;
static SRWLOCK mu = SRWLOCK_INIT;
static CONDITION_VARIABLE wake = CONDITION_VARIABLE_INIT;
#define LOCK() AcquireSRWLockExclusive(&mu)
#define UNLOCK() ReleaseSRWLockExclusive(&mu)
#define SIGNAL() WakeConditionVariable(&wake)
#define WAIT(ms) SleepConditionVariableSRW(&wake, &mu, (ms), 0)
#else
static pthread_t worker;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wake = PTHREAD_COND_INITIALIZER;
#define LOCK() pthread_mutex_lock(&mu)
#define UNLOCK() pthread_mutex_unlock(&mu)
#define SIGNAL() pthread_cond_signal(&wake)
static void WAIT(int ms) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_nsec += ms * 1000000L;
    ts.tv_sec += ts.tv_nsec / 1000000000L;
    ts.tv_nsec %= 1000000000L;
    pthread_cond_timedwait(&wake, &mu, &ts);
}
#endif

static int64_t pool_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
}

int pty_pool_target(void)      { return g_target; }
int pty_pool_ready_count(void) {
    int n = 0;
    LOCK();
    for (int i = 0; i < PTY_POOL_MAX; i++) n += g_spares[i].live && g_spares[i].ready;
    UNLOCK();
    return n;
}

static void spare_drop(spare_t *sp) {
    if (sp->live) {
        if (sp->pty.alive) bridge_pty_signal(&sp->pty, 9 /*SIGKILL*/);
        bridge_pty_close(&sp->pty);
    }
    memset(sp, 0, sizeof *sp);
}

static int spare_spawn(spare_t *sp, int64_t now) {
    memset(sp, 0, sizeof *sp);
    if (bridge_pty_spawn(&sp->pty, g_shell, NULL, /*no_echo=*/1) != 0) return -1;
    if (bridge_pty_write_all(&sp->pty, g_init, g_init_len) != 0) {
        bridge_pty_close(&sp->pty);
        return -1;
    }
    sp->live = 1;
    sp->spawned_ms = now;
    return 0;
}

// Read pending bytes, looking for the marker. Keeps only a tail so a chatty
// shell profile can't overflow; the marker itself is short.
static void spare_poll_ready(spare_t *sp) {
    for (int reads = 0; reads < 16; reads++) {
        if (sp->rlen > sizeof sp->rbuf / 2) {
            size_t keep = sizeof MARKER;
            memmove(sp->rbuf, sp->rbuf + sp->rlen - keep, keep);
            sp->rlen = keep;
        }
        long n = bridge_pty_read(&sp->pty, sp->rbuf + sp->rlen, sizeof sp->rbuf - sp->rlen);
        if (n <= 0) return;
        sp->rlen += (size_t)n;
        if (find_bytes(sp->rbuf, sp->rlen, MARKER, sizeof MARKER - 1)) {
            sp->ready = 1;
            sp->rlen = 0;
            // Drain the marker's trailing newline so the adopting RUN's
            // begin-drain sees only its own bytes.
            char sink[64];
            (void)bridge_pty_read(&sp->pty, sink, sizeof sink);
            return;
        }
    }
}

int pty_pool_take(bridge_pty_t *out) {
    if (!g_target) return 0;
    LOCK();
    for (int i = 0; i < g_target; i++) {
        spare_t *sp = &g_spares[i];
        if (!sp->ready) continue;
        int code;
        if (bridge_pty_reap(&sp->pty, &code)) {
            sp->ready = 0; // worker cleans up the dead shell
            SIGNAL();
            continue;
        }
        *out = sp->pty;
        memset(sp, 0, sizeof *sp);
        SIGNAL();
        UNLOCK();
        return 1;
    }
    UNLOCK();
    return 0;
}

#ifdef _WIN32
static DWORD WINAPI refill(void *unused) {
#else
static void *refill(void *unused) {
#endif
    (void)unused;
    int64_t retry = 0;
    LOCK();
    while (!stopping) {
        int64_t now = pool_now_ms();
        int pending = 0;
        for (int i = 0; i < g_target && !stopping; i++) {
            spare_t *sp = &g_spares[i];
            int code;
            if (sp->live && (!sp->pty.alive || bridge_pty_reap(&sp->pty, &code) ||
                now - sp->spawned_ms > (sp->ready ? PTY_POOL_MAX_AGE_MS : 30000))) {
                if (!sp->ready) retry = now + 1000;
                spare_t old = *sp;
                memset(sp, 0, sizeof *sp);
                UNLOCK();
                spare_drop(&old);
                LOCK();
            }
            if (sp->ready || stopping) continue;
            // Unpublished slots belong exclusively to this worker. Spawn
            // into a local so take() can keep scanning while forkpty runs.
            if (!sp->live && now >= retry) {
                spare_t fresh;
                UNLOCK();
                int rc = spare_spawn(&fresh, now);
                LOCK();
                if (!rc) *sp = fresh;
                else retry = pool_now_ms() + 1000;
            }
            if (sp->live) spare_poll_ready(sp);
            if (!sp->ready) pending = 1;
        }
        if (stopping) break;
        // Recheck holes: take() may have signalled while we were spawning.
        int hole = 0;
        for (int i = 0; i < g_target; i++) if (!g_spares[i].live) hole = 1;
        if (hole && pool_now_ms() >= retry) continue;
        WAIT(pending && !hole ? 1 : 1000);
    }
    UNLOCK();
    return 0;
}

void pty_pool_init(const char *shell, const char *init, size_t init_len) {
    if (init_len > BRIDGE_PTY_INIT_CAP) return;
    const char *env = getenv("BRIDGE_SPARES");
    long n = env && *env ? strtol(env, NULL, 10) : PTY_POOL_MAX;
    if (n <= 0) return;
    g_target = n > PTY_POOL_MAX ? PTY_POOL_MAX : (int)n;
    g_shell = shell;
    memcpy(g_init, init, init_len);
    memcpy(g_init + init_len, MARKER_CMD, sizeof MARKER_CMD - 1);
    g_init_len = init_len + sizeof MARKER_CMD - 1;
    stopping = 0;
#ifdef _WIN32
    // Initialise the shared tools PATH before concurrent shell resolution.
    (void)bridge_pty_resolve_shell(shell);
    worker = CreateThread(NULL, 0, refill, NULL, 0, NULL);
    if (worker) return;
#else
    if (!pthread_create(&worker, NULL, refill, NULL)) return;
#endif
    fprintf(stderr, "pty pool: worker unavailable, using cold shells\n");
    g_target = 0;
}

void pty_pool_shutdown(void) {
    if (!g_target) return;
    LOCK();
    stopping = 1;
    SIGNAL();
    UNLOCK();
#ifdef _WIN32
    WaitForSingleObject(worker, INFINITE);
    CloseHandle(worker);
#else
    pthread_join(worker, NULL);
#endif
    for (int i = 0; i < g_target; i++) spare_drop(&g_spares[i]);
    g_target = 0;
}

size_t pty_pool_cd_prefix(const char *cwd, char *out, size_t cap) {
    static const char head[] = "cd -- '";
    static const char tail[] = "' || exit 1; ";
    size_t n = 0;
    #define PUT(s, l) do { if (n + (l) >= cap) return 0; memcpy(out + n, (s), (l)); n += (l); } while (0)
    PUT(head, sizeof head - 1);
    for (const char *p = cwd; *p; p++) {
        if (*p == '\'') PUT("'\\''", 4);
        else PUT(p, 1);
    }
    PUT(tail, sizeof tail - 1);
    #undef PUT
    out[n] = '\0';
    return n;
}
