// See preview_tcp.h.
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "preview_tcp.h"
#include "preview.h"
#include "json.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#  include <ws2tcpip.h>
static void pt_close(SOCKET s) { closesocket(s); }
static void pt_setup(SOCKET s) { SetHandleInformation((HANDLE)s, HANDLE_FLAG_INHERIT, 0); }
static int pt_retry(void) { return WSAGetLastError() == WSAEWOULDBLOCK; }
#  define pt_recv(fd, b, n) recv(fd, (char *)(b), (int)(n), 0)
#  define pt_send(fd, b, n) send(fd, (const char *)(b), (int)(n), 0)
#else
#  include <errno.h>
#  include <fcntl.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <sys/socket.h>
#  include <unistd.h>
static void pt_close(int s) { close(s); }
static void pt_setup(int s) {
    int one = 1;
    fcntl(s, F_SETFD, FD_CLOEXEC);
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}
static int pt_retry(void) { return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR; }
#  ifndef MSG_NOSIGNAL
#    define MSG_NOSIGNAL 0
#  endif
#  define pt_recv(fd, b, n) recv(fd, b, n, 0)
#  define pt_send(fd, b, n) send(fd, b, n, MSG_NOSIGNAL)
#endif

// Blocks the main loop. Loopback connects at once; Windows retries a dead port for ~2 s.
#define PREVIEW_TCP_CONNECT_MS 250

// {"type":"preview:tcp_<type>","payload":{"streamId":<id>[,"error":<err>][,"bytes":<n>]}}
static int emit(preview_tcp_relay_t *r, const char *type, const char *id, const char *err, size_t bytes) {
    char b[768]; size_t u = 0;
    int n = snprintf(b, sizeof b, "{\"type\":\"preview:tcp_%s\",\"payload\":{\"streamId\":", type);
    u = (size_t)n;
    if (json_emit_str(b, sizeof b, &u, id, -1) < 0) return -1;
    if (err && (json_emit_raw(b, sizeof b, &u, ",\"error\":", 9) < 0 || json_emit_str(b, sizeof b, &u, err, -1) < 0)) return -1;
    if (bytes) {
        char num[40];
        n = snprintf(num, sizeof num, ",\"bytes\":%lu", (unsigned long)bytes);
        if (json_emit_raw(b, sizeof b, &u, num, (size_t)n) < 0) return -1;
    }
    if (json_emit_raw(b, sizeof b, &u, "}}", 2) < 0) return -1;
    return r->send(r->send_ctx, b, u);
}

static void stream_free(preview_tcp_stream_t *s) {
    if (s->fd != WS_INVALID_FD) pt_close(s->fd);
    free(s->outq);
    memset(s, 0, sizeof *s);
    s->fd = WS_INVALID_FD;
}

static void stream_end(preview_tcp_relay_t *r, preview_tcp_stream_t *s, const char *err) {
    (void)emit(r, "close", s->id, err, 0);
    stream_free(s);
}

void preview_tcp_init(preview_tcp_relay_t *r, preview_tcp_send_fn send, preview_tcp_busy_fn busy, void *ctx) {
    memset(r, 0, sizeof *r);
    for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS; i++) r->streams[i].fd = WS_INVALID_FD;
    r->send = send; r->busy = busy; r->send_ctx = ctx;
}

void preview_tcp_close_all(preview_tcp_relay_t *r) {
    for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS; i++) stream_free(&r->streams[i]);
}

static preview_tcp_stream_t *find(preview_tcp_relay_t *r, const char *id) {
    for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS; i++)
        if (r->streams[i].fd != WS_INVALID_FD && strcmp(r->streams[i].id, id) == 0) return &r->streams[i];
    return NULL;
}

static void on_open(preview_tcp_relay_t *r, const char *id, const char *payload, size_t len) {
    char err[200] = "";
    if (bridge_preview_authorize(payload, len, err, sizeof err) != 0) { (void)emit(r, "opened", id, err, 0); return; }
    preview_tcp_stream_t *s = NULL;
    for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS && !s; i++)
        if (r->streams[i].fd == WS_INVALID_FD) s = &r->streams[i];
    if (!s || find(r, id)) { (void)emit(r, "opened", id, s ? "preview: duplicate stream" : "preview: too many connections", 0); return; }
    long port = 0;
    (void)json_get_long(payload, len, "port", &port);   // validated by authorize
    ws_fd_t fd = ws_tcp_connect("127.0.0.1", (uint16_t)port, PREVIEW_TCP_CONNECT_MS, err, sizeof err);
    if (fd == WS_INVALID_FD) {
        snprintf(err, sizeof err, "Nothing is listening on 127.0.0.1:%ld", port);
        (void)emit(r, "opened", id, err, 0);
        return;
    }
    pt_setup(fd);
    s->fd = fd;
    snprintf(s->id, sizeof s->id, "%s", id);
    if (emit(r, "opened", id, NULL, 0) != 0) stream_free(s);
}

// Hand queued bytes to the local server and ack what it took.
static void flush_outq(preview_tcp_relay_t *r, preview_tcp_stream_t *s) {
    size_t off = 0;
    while (off < s->outq_len) {
        long w = (long)pt_send(s->fd, s->outq + off, s->outq_len - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && pt_retry()) break;
        // The server stopped reading (e.g. answered 413 early): its response may
        // still be readable, so drop the upload and let the read side finish.
        off = s->outq_len;
    }
    if (!off) return;
    memmove(s->outq, s->outq + off, s->outq_len - off);
    s->outq_len -= off;
    if (emit(r, "ack", s->id, NULL, off) != 0) stream_free(s);
}

static void on_data(preview_tcp_relay_t *r, preview_tcp_stream_t *s, const char *payload, size_t len) {
    const char *b64 = NULL; size_t b64_len = 0;
    if (!json_get_str(payload, len, "b64", &b64, &b64_len) || !b64_len) return;
    static uint8_t raw[PREVIEW_TCP_CHUNK + 64];
    size_t n = b64_decode(b64, b64_len, raw, sizeof raw);
    if (!n) { stream_end(r, s, "preview: invalid data"); return; }
    if (s->outq_len + n > PREVIEW_TCP_WINDOW) { stream_end(r, s, "preview: window exceeded"); return; }
    if (s->outq_len + n > s->outq_cap) {
        size_t cap = s->outq_cap ? s->outq_cap : 64 * 1024;
        while (cap < s->outq_len + n) cap *= 2;
        uint8_t *q = realloc(s->outq, cap);
        if (!q) { stream_end(r, s, "preview: out of memory"); return; }
        s->outq = q; s->outq_cap = cap;
    }
    memcpy(s->outq + s->outq_len, raw, n);
    s->outq_len += n;
    flush_outq(r, s);
}

void preview_tcp_on_frame(preview_tcp_relay_t *r, const char *type, size_t type_len, const char *payload, size_t len) {
    #define IS(t) (type_len == sizeof(t) - 1 && memcmp(type, t, sizeof(t) - 1) == 0)
    char id[PREVIEW_TCP_ID_CAP]; size_t id_len = 0;
    if (!json_get_str_decoded(payload, len, "streamId", id, sizeof id, &id_len) || !id_len) return;
    if (IS("open")) { on_open(r, id, payload, len); return; }
    preview_tcp_stream_t *s = find(r, id);
    if (!s) return;
    if (IS("data")) on_data(r, s, payload, len);
    else if (IS("ack")) {
        long n = 0;
        if (json_get_long(payload, len, "bytes", &n) && n > 0)
            s->unacked = (size_t)n < s->unacked ? s->unacked - (size_t)n : 0;
    } else if (IS("close")) stream_free(s);
    #undef IS
}

void preview_tcp_fill_pfds(preview_tcp_relay_t *r, struct pollfd *pfds, size_t *n, size_t cap) {
    int busy = r->busy && r->busy(r->send_ctx);
    for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS && *n < cap; i++) {
        preview_tcp_stream_t *s = &r->streams[i];
        if (s->fd == WS_INVALID_FD) continue;
        short ev = 0;
        if (!busy && s->unacked + PREVIEW_TCP_CHUNK <= PREVIEW_TCP_WINDOW) ev |= POLLIN;
        if (s->outq_len) ev |= POLLOUT;
        // Paused: leave it out, or a pending POLLHUP would spin the loop.
        if (!ev) continue;
        pfds[*n].fd = s->fd; pfds[*n].events = ev; pfds[*n].revents = 0; (*n)++;
    }
}

static void on_readable(preview_tcp_relay_t *r, preview_tcp_stream_t *s) {
    static uint8_t raw[PREVIEW_TCP_CHUNK];
    static char buf[PREVIEW_TCP_CHUNK * 4 / 3 + 512];
    long n = (long)pt_recv(s->fd, raw, sizeof raw);
    if (n < 0 && pt_retry()) return;
    if (n <= 0) { stream_end(r, s, n < 0 ? "preview: local connection reset" : NULL); return; }
    size_t u = 0;
    static const char head[] = "{\"type\":\"preview:tcp_data\",\"payload\":{\"streamId\":";
    (void)json_emit_raw(buf, sizeof buf, &u, head, sizeof head - 1);
    if (json_emit_str(buf, sizeof buf, &u, s->id, -1) < 0 || json_emit_raw(buf, sizeof buf, &u, ",\"b64\":\"", 8) < 0) { stream_end(r, s, "preview: encode failed"); return; }
    size_t bl = b64_encode(raw, (size_t)n, buf + u, sizeof buf - u - 4);
    if (!bl) { stream_end(r, s, "preview: encode failed"); return; }
    u += bl;
    memcpy(buf + u, "\"}}", 3); u += 3;
    s->unacked += (size_t)n;
    if (r->send(r->send_ctx, buf, u) != 0) stream_free(s);
}

void preview_tcp_service(preview_tcp_relay_t *r, const struct pollfd *pfds, size_t first, size_t n) {
    for (size_t k = first; k < first + n; k++) {
        const struct pollfd *p = &pfds[k];
        if (!p->revents) continue;
        for (int i = 0; i < PREVIEW_TCP_MAX_STREAMS; i++) {
            preview_tcp_stream_t *s = &r->streams[i];
            if (s->fd != p->fd) continue;
            if (p->revents & (POLLOUT | POLLERR)) flush_outq(r, s);
            // Errors surface through recv, after any response bytes still buffered.
            if (s->fd != WS_INVALID_FD && (p->events & POLLIN) && (p->revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
                on_readable(r, s);
            break;
        }
    }
}
