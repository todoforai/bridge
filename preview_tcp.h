// live_preview raw TCP relay: the backend speaks HTTP, the bridge only pipes
// bytes to 127.0.0.1:<port>, so nothing here limits size, duration or streaming.
//
//   backend → bridge: preview:tcp_open {streamId, port}
//   bridge → backend: preview:tcp_opened {streamId, error?}
//   both ways:        preview:tcp_data  {streamId, b64}   raw ≤ PREVIEW_TCP_CHUNK
//                     preview:tcp_ack   {streamId, bytes} receiver consumed these
//                     preview:tcp_close {streamId, error?} after the last data
//
// Flow control: each side keeps ≤ PREVIEW_TCP_WINDOW unacked bytes in flight per
// stream, so a slow browser pauses the local server instead of filling memory.
#ifndef BRIDGE_PREVIEW_TCP_H
#define BRIDGE_PREVIEW_TCP_H

#include "ws.h"
#ifndef _WIN32
#  include <poll.h>
#endif
#include <stddef.h>
#include <stdint.h>

#define PREVIEW_TCP_MAX_STREAMS 128
#define PREVIEW_TCP_ID_CAP      64
#define PREVIEW_TCP_CHUNK       (40 * 1024)    // b64 + envelope < 64KB Noise cap
#define PREVIEW_TCP_WINDOW      (1024 * 1024)

typedef int (*preview_tcp_send_fn)(void *ctx, const char *json, size_t len);
typedef int (*preview_tcp_busy_fn)(void *ctx);

typedef struct {
    ws_fd_t  fd;                     // WS_INVALID_FD when free
    char     id[PREVIEW_TCP_ID_CAP];
    size_t   unacked;                // sent to the backend, not yet consumed there
    uint8_t *outq;                   // for the local server; ≤ PREVIEW_TCP_WINDOW
    size_t   outq_len, outq_cap;
} preview_tcp_stream_t;

typedef struct {
    preview_tcp_stream_t streams[PREVIEW_TCP_MAX_STREAMS];
    preview_tcp_send_fn  send;
    preview_tcp_busy_fn  busy;
    void                *send_ctx;
} preview_tcp_relay_t;

void preview_tcp_init(preview_tcp_relay_t *r, preview_tcp_send_fn send, preview_tcp_busy_fn busy, void *ctx);
void preview_tcp_close_all(preview_tcp_relay_t *r);

// `type` is the frame type after "preview:tcp_" ("open" | "data" | "ack" | "close").
void preview_tcp_on_frame(preview_tcp_relay_t *r, const char *type, size_t type_len, const char *payload, size_t len);

void preview_tcp_fill_pfds(preview_tcp_relay_t *r, struct pollfd *pfds, size_t *n, size_t cap);
void preview_tcp_service(preview_tcp_relay_t *r, const struct pollfd *pfds, size_t first, size_t n);

#endif
