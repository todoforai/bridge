#ifndef BRIDGE_IDENTITY_H
#define BRIDGE_IDENTITY_H

#include <stddef.h>

// BRIDGE_VERSION is injected by the Makefile via -D from `git describe`.
// Fallback for tooling/IDE indexers that don't set it.
#ifndef BRIDGE_VERSION
#define BRIDGE_VERSION "dev"
#endif

// Largest plaintext frame this bridge accepts from the backend, advertised as
// identity `maxFrame`. The backend keeps older bridges (no field) at 64 KiB.
// Outbound frames stay capped at MAX_MSG (main.c).
#define BRIDGE_MAX_RECV_FRAME (1024 * 1024)

// Build identity JSON into out. Returns length written, or -1 on overflow.
// `top_level`: when non-zero, emit just the inner data object (for embedding
// in other payloads like enroll redeem). When zero, wrap as a control message.
int bridge_identity_json(char *out, size_t out_cap, int top_level);

// Set by the daemon when native cloud SSH may be offered (cloud_ssh.h);
// advertised as `cloudSsh: true` only on a PC-type device.
extern int g_identity_cloud_ssh;

// Populate provided buffers with identity strings. Returns 0.
// Caller-owned buffers: caller must ensure each is large enough.
typedef struct {
    char os[65];             // uname.sysname: "Linux", "Darwin", …
    char arch[65];           // uname.machine
    char hostname[65];
    char kernel[65];         // uname.release
    char distro[65];         // "ubuntu", "debian", "macos", "windows" — best-effort
    char distro_version[32]; // "22.04", "14.5", "10.0.19045"
    char device_type[16];    // matches DeviceType enum: "PC", "SANDBOX", "UNKNOWN"
    char user[64];
    char shell[128];
    char home[256];
    char cwd[512];
    char machine_id[65];     // /etc/machine-id | IOPlatformUUID | Win MachineGuid (empty if unavailable)
    // Host-shape signals a browser can also see (hardwareConcurrency, screen):
    // the backend matches a web frontend to a bridge with them. Best-effort.
    char cores[8];           // online logical CPUs, "" if unknown
    char screen[24];         // primary display "WxH" in physical pixels, "" if unknown
    char gpu[128];           // primary GPU name, "" if unknown
} bridge_identity_t;

void bridge_identity_gather(bridge_identity_t *id);

#endif
