#define _POSIX_C_SOURCE 200809L
#include "identity.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <lmcons.h>      // UNLEN
#  include <direct.h>      // _getcwd
#  define strcasecmp  _stricmp
#  define strncasecmp _strnicmp
#  ifdef _MSC_VER            // MSVC CRT spells these with an underscore
#    define popen  _popen
#    define pclose _pclose
#  endif
#else
#  include <dirent.h>
#  include <pwd.h>
#  include <strings.h>
#  include <sys/utsname.h>
#  include <unistd.h>
#endif

#include "json.h"
#include "pty.h"

// Read first matching `KEY=value` line from a small text file. Strips surrounding
// quotes. Returns 0 on found, -1 otherwise. Caller-owned `out` is NUL-terminated.
static int read_kv(const char *path, const char *key, char *out, size_t out_cap) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char line[256];
    size_t klen = strlen(key);
    int found = -1;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, klen) != 0 || line[klen] != '=') continue;
        const char *v = line + klen + 1;
        // Strip newline + surrounding quotes directly into out (size-aware).
        size_t oi = 0;
        for (const char *p = v; *p && *p != '\n' && *p != '\r' && oi + 1 < out_cap; p++) {
            if (*p == '"') continue;
            out[oi++] = *p;
        }
        out[oi] = '\0';
        found = 0;
        break;
    }
    fclose(f);
    return found;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

// Detect SANDBOX-ness from the host. Two signals (any one suffices):
//   1. Marker file dropped into the rootfs at build time.
//   2. Firecracker DMI product name (Linux, when DMI is exposed).
static int is_sandbox(void) {
    if (file_exists("/etc/todoforai-sandbox")) return 1;
    FILE *f = fopen("/sys/class/dmi/id/product_name", "r");
    if (f) {
        char buf[64] = {0};
        if (fgets(buf, sizeof(buf), f)) {
            // strip trailing whitespace
            size_t n = strlen(buf);
            while (n && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' ')) buf[--n] = '\0';
        }
        fclose(f);
        if (strcasecmp(buf, "Firecracker") == 0) return 1;
    }
    return 0;
}

// Best-effort: fill distro + distro_version from OS-specific sources.
// Linux:   /etc/os-release (ID, VERSION_ID)
// macOS:   sw_vers via popen (ProductName, ProductVersion) — small and standard
// Windows builds aren't supported here yet; leaves empty strings.
static void detect_distro(const char *os_sysname, char *distro, size_t dcap, char *ver, size_t vcap) {
    distro[0] = ver[0] = '\0';
    if (strcasecmp(os_sysname, "Linux") == 0) {
        if (read_kv("/etc/os-release", "ID", distro, dcap) < 0) {
            snprintf(distro, dcap, "linux");
        }
        read_kv("/etc/os-release", "VERSION_ID", ver, vcap);
    } else if (strcasecmp(os_sysname, "Darwin") == 0) {
        snprintf(distro, dcap, "macos");
        FILE *p = popen("sw_vers -productVersion 2>/dev/null", "r");
        if (p) {
            if (fgets(ver, (int)vcap, p)) {
                size_t n = strlen(ver);
                while (n && (ver[n-1] == '\n' || ver[n-1] == '\r')) ver[--n] = '\0';
            }
            pclose(p);
        }
    }
}

// Best-effort host-stable machine identifier. Read-only OS-provided UUID with
// no PII (not MAC/serial). Empty string when unavailable (locked-down kernels,
// containers without /etc/machine-id, no ioreg, etc.) — backend treats it as
// optional. Trims to fit `cap-1` chars.
static void detect_machine_id(const char *os_sysname, char *out, size_t cap) {
    out[0] = '\0';
#ifdef _WIN32
    (void)os_sysname;
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Cryptography", 0,
                      KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        // Leave room for our own NUL terminator — RegQueryValueExA only writes
        // one when the source value is itself NUL-terminated.
        DWORD type = 0, n = (DWORD)(cap - 1);
        if (RegQueryValueExA(k, "MachineGuid", NULL, &type,
                             (LPBYTE)out, &n) != ERROR_SUCCESS || type != REG_SZ) {
            out[0] = '\0';
        } else {
            out[n < cap ? n : cap - 1] = '\0';
        }
        RegCloseKey(k);
    }
#else
    FILE *f = NULL;
    if (strcasecmp(os_sysname, "Linux") == 0) {
        f = fopen("/etc/machine-id", "r");
        if (!f) f = fopen("/var/lib/dbus/machine-id", "r");
    } else if (strcasecmp(os_sysname, "Darwin") == 0) {
        f = popen("ioreg -d2 -c IOPlatformExpertDevice 2>/dev/null "
                  "| awk -F'\"' '/IOPlatformUUID/{print $4; exit}'", "r");
        if (f) {
            if (fgets(out, (int)cap, f)) { /* fall through */ }
            pclose(f);
            f = NULL;
        }
    }
    if (f) {
        if (!fgets(out, (int)cap, f)) out[0] = '\0';
        fclose(f);
    }
#endif
    // Strip trailing whitespace/newline.
    size_t n = strlen(out);
    while (n && (out[n-1] == '\n' || out[n-1] == '\r' || out[n-1] == ' ' || out[n-1] == '\t'))
        out[--n] = '\0';
}

// Map host info to a DeviceType enum value the backend understands.
// Only the bridge itself enrolls via this code path → the answer is PC, SANDBOX,
// or (defensively) UNKNOWN. Other device types come from other binaries.
static void detect_device_type(const char *os_sysname, char *out, size_t cap) {
    if (is_sandbox()) {
        snprintf(out, cap, "SANDBOX");
        return;
    }
    if (strcasecmp(os_sysname, "Linux")  == 0 ||
        strcasecmp(os_sysname, "Darwin") == 0) {
        snprintf(out, cap, "PC");
        return;
    }
    // MSYS/Cygwin/MinGW report "MINGW64_NT-…", "CYGWIN_NT-…" — treat as PC.
    if (strncasecmp(os_sysname, "MINGW",  5) == 0 ||
        strncasecmp(os_sysname, "MSYS",   4) == 0 ||
        strncasecmp(os_sysname, "CYGWIN", 6) == 0 ||
        strncasecmp(os_sysname, "Windows", 7) == 0) {
        snprintf(out, cap, "PC");
        return;
    }
    snprintf(out, cap, "UNKNOWN");
}

// Primary display mode "WxH": Windows virtual primary screen, macOS
// system_profiler, Linux the first connected DRM output (no X/Wayland needed).
static void detect_screen(char *out, size_t cap) {
    out[0] = '\0';
#ifdef _WIN32
    snprintf(out, cap, "%dx%d", GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
#elif defined(__APPLE__)
    FILE *p = popen("system_profiler SPDisplaysDataType 2>/dev/null | awk '/Resolution:/{print $2\"x\"$4; exit}'", "r");
    if (p) {
        if (fgets(out, (int)cap, p)) out[strcspn(out, "\r\n")] = '\0';
        pclose(p);
    }
#else
    DIR *d = opendir("/sys/class/drm");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d)) && !out[0]) {
        if (!strchr(e->d_name, '-')) continue;  // card1-DP-1, not card1
        char path[300], buf[64] = {0};
        snprintf(path, sizeof path, "/sys/class/drm/%s/status", e->d_name);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        int connected = fgets(buf, sizeof buf, f) && strncmp(buf, "connected", 9) == 0;
        fclose(f);
        if (!connected) continue;
        snprintf(path, sizeof path, "/sys/class/drm/%s/modes", e->d_name);
        f = fopen(path, "r");
        if (!f) continue;
        if (fgets(buf, sizeof buf, f)) { buf[strcspn(buf, "\r\n")] = '\0'; snprintf(out, cap, "%.23s", buf); }
        fclose(f);
    }
    closedir(d);
#endif
}

// Primary GPU marketing name — compared by model tokens against the browser's
// WebGL renderer string. Linux: boot_vga PCI ids resolved through pci.ids;
// macOS: system_profiler; Windows: display adapter DriverDesc.
static void detect_gpu(char *out, size_t cap) {
    out[0] = '\0';
#ifdef _WIN32
    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
                      0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        DWORD type = 0, n = (DWORD)(cap - 1);
        if (RegQueryValueExA(k, "DriverDesc", NULL, &type, (LPBYTE)out, &n) == ERROR_SUCCESS && type == REG_SZ)
            out[n < cap ? n : cap - 1] = '\0';
        else out[0] = '\0';
        RegCloseKey(k);
    }
#elif defined(__APPLE__)
    FILE *p = popen("system_profiler SPDisplaysDataType 2>/dev/null | awk -F': ' '/Chipset Model/{print $2; exit}'", "r");
    if (p) {
        if (fgets(out, (int)cap, p)) out[strcspn(out, "\r\n")] = '\0';
        pclose(p);
    }
#else
    // Pick the boot VGA card (falls back to the first card with a PCI device).
    char vendor[16] = "", device[16] = "";
    DIR *d = opendir("/sys/class/drm");
    if (!d) return;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (strncmp(e->d_name, "card", 4) != 0 || strchr(e->d_name, '-')) continue;
        char path[300], v[16], dv[16], boot[4] = "0";
        snprintf(path, sizeof path, "/sys/class/drm/%s/device/vendor", e->d_name);
        FILE *f = fopen(path, "r"); if (!f) continue;
        if (!fgets(v, sizeof v, f)) v[0] = '\0';
        fclose(f);
        snprintf(path, sizeof path, "/sys/class/drm/%s/device/device", e->d_name);
        f = fopen(path, "r"); if (!f) continue;
        if (!fgets(dv, sizeof dv, f)) dv[0] = '\0';
        fclose(f);
        snprintf(path, sizeof path, "/sys/class/drm/%s/device/boot_vga", e->d_name);
        f = fopen(path, "r"); if (f) { if (!fgets(boot, sizeof boot, f)) boot[0] = '0'; fclose(f); }
        if (!vendor[0] || boot[0] == '1') {
            snprintf(vendor, sizeof vendor, "%.4s", v + (strncmp(v, "0x", 2) == 0 ? 2 : 0));
            snprintf(device, sizeof device, "%.4s", dv + (strncmp(dv, "0x", 2) == 0 ? 2 : 0));
        }
        if (boot[0] == '1') break;
    }
    closedir(d);
    if (!vendor[0]) return;
    static const char *const dbs[] = { "/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids" };
    FILE *f = NULL;
    for (size_t i = 0; i < sizeof dbs / sizeof *dbs && !f; i++) f = fopen(dbs[i], "r");
    if (!f) { snprintf(out, cap, "pci:%s:%s", vendor, device); return; }
    char line[256], vname[64] = "";
    int in_vendor = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        if (line[0] != '\t') {                       // vendor line: "10de  NVIDIA Corporation"
            in_vendor = strncasecmp(line, vendor, 4) == 0;
            if (in_vendor) { snprintf(vname, sizeof vname, "%.63s", line + 6); vname[strcspn(vname, "\r\n")] = '\0'; }
            else if (vname[0]) break;                 // past our vendor block
        } else if (in_vendor && line[1] != '\t' && strncasecmp(line + 1, device, 4) == 0) {
            line[strcspn(line, "\r\n")] = '\0';
            // "NVIDIA Corporation GA102 [GeForce RTX 3090]"
            size_t n = strlen(vname);
            memcpy(out, vname, n < cap - 1 ? n : cap - 1);
            out[n < cap - 1 ? n : cap - 1] = '\0';
            strncat(out, " ", cap - strlen(out) - 1);
            strncat(out, line + 7, cap - strlen(out) - 1);
            break;
        }
    }
    fclose(f);
    if (!out[0] && vname[0]) snprintf(out, cap, "%s %s", vname, device);
#endif
}

void bridge_identity_gather(bridge_identity_t *id) {
    memset(id, 0, sizeof(*id));
    // Report the actual RUN shell, not the user's login shell.
    snprintf(id->shell, sizeof(id->shell), "%s", bridge_pty_resolve_shell(NULL));

#ifdef _WIN32
    snprintf(id->os, sizeof(id->os), "Windows");
    SYSTEM_INFO si; GetNativeSystemInfo(&si);
    const char *arch = "unknown";
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: arch = "x86_64"; break;
        case PROCESSOR_ARCHITECTURE_ARM64: arch = "aarch64"; break;
        case PROCESSOR_ARCHITECTURE_INTEL: arch = "i686"; break;
    }
    snprintf(id->arch, sizeof(id->arch), "%s", arch);

    DWORD hn = sizeof(id->hostname);
    if (!GetComputerNameExA(ComputerNameDnsHostname, id->hostname, &hn))
        snprintf(id->hostname, sizeof(id->hostname), "unknown");

    // RtlGetVersion gives the actual OS version (GetVersionEx lies post-Win8.1).
    typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOEXW *);
    OSVERSIONINFOEXW vi = { .dwOSVersionInfoSize = sizeof(vi) };
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    RtlGetVersion_t fn = ntdll ? (RtlGetVersion_t)(void*)GetProcAddress(ntdll, "RtlGetVersion") : NULL;
    if (fn && fn(&vi) == 0) {
        snprintf(id->kernel, sizeof(id->kernel), "%lu.%lu.%lu",
                 (unsigned long)vi.dwMajorVersion,
                 (unsigned long)vi.dwMinorVersion,
                 (unsigned long)vi.dwBuildNumber);
        snprintf(id->distro, sizeof(id->distro), "windows");
        snprintf(id->distro_version, sizeof(id->distro_version), "%lu.%lu.%lu",
                 (unsigned long)vi.dwMajorVersion,
                 (unsigned long)vi.dwMinorVersion,
                 (unsigned long)vi.dwBuildNumber);
    } else {
        snprintf(id->kernel, sizeof(id->kernel), "unknown");
        snprintf(id->distro, sizeof(id->distro), "windows");
    }

    snprintf(id->device_type, sizeof(id->device_type), "PC");

    char ubuf[UNLEN + 1]; DWORD ulen = sizeof(ubuf);
    if (GetUserNameA(ubuf, &ulen)) snprintf(id->user, sizeof(id->user), "%s", ubuf);
    else                           snprintf(id->user, sizeof(id->user), "unknown");

    const char *home = getenv("USERPROFILE");
    snprintf(id->home, sizeof(id->home), "%s", home ? home : "C:\\");

    if (!_getcwd(id->cwd, sizeof(id->cwd)))
        snprintf(id->cwd, sizeof(id->cwd), "C:\\");
#else
    struct utsname un;
    if (uname(&un) == 0) {
        snprintf(id->os,       sizeof(id->os),       "%s", un.sysname);
        snprintf(id->arch,     sizeof(id->arch),     "%s", un.machine);
        snprintf(id->hostname, sizeof(id->hostname), "%s", un.nodename);
        snprintf(id->kernel,   sizeof(id->kernel),   "%s", un.release);
    } else {
        snprintf(id->os,       sizeof(id->os),       "unknown");
        snprintf(id->arch,     sizeof(id->arch),     "unknown");
        snprintf(id->hostname, sizeof(id->hostname), "unknown");
        snprintf(id->kernel,   sizeof(id->kernel),   "unknown");
    }

    detect_distro(id->os, id->distro, sizeof(id->distro), id->distro_version, sizeof(id->distro_version));
    detect_device_type(id->os, id->device_type, sizeof(id->device_type));

    struct passwd *pw = getpwuid(getuid());
    if (pw) {
        snprintf(id->user,  sizeof(id->user),  "%s", pw->pw_name ? pw->pw_name : "unknown");
        snprintf(id->home,  sizeof(id->home),  "%s", pw->pw_dir ? pw->pw_dir : "/");
    } else {
        snprintf(id->user,  sizeof(id->user),  "unknown");
        snprintf(id->home,  sizeof(id->home),  "/");
    }

    if (!getcwd(id->cwd, sizeof(id->cwd))) {
        snprintf(id->cwd, sizeof(id->cwd), "/");
    }
#endif

    detect_machine_id(id->os, id->machine_id, sizeof(id->machine_id));
#ifdef _WIN32
    snprintf(id->cores, sizeof(id->cores), "%lu", (unsigned long)si.dwNumberOfProcessors);
#else
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    if (n > 0 && n < 100000) snprintf(id->cores, sizeof(id->cores), "%d", (int)n); else id->cores[0] = '\0';
#endif
    detect_screen(id->screen, sizeof(id->screen));
    detect_gpu(id->gpu, sizeof(id->gpu));

    // Sanitize all fields: replace control bytes with space — keeps the
    // resulting JSON identifiers ASCII-clean even if a hostname/distro field
    // accidentally contains a stray byte.
    char *fields[] = { id->os, id->arch, id->hostname, id->kernel, id->distro,
                       id->distro_version, id->device_type, id->user,
                       id->shell, id->home, id->cwd, id->machine_id, id->cores, id->screen, id->gpu };
    for (size_t f = 0; f < sizeof(fields)/sizeof(fields[0]); f++) {
        for (char *p = fields[f]; *p; p++) {
            if ((unsigned char)*p < 0x20) *p = ' ';
        }
    }
}

int g_identity_cloud_ssh;

int bridge_identity_json(char *out, size_t out_cap, int top_level) {
    bridge_identity_t id;
    bridge_identity_gather(&id);

    size_t u = 0;
    if (!top_level) {
        if (json_emit_raw(out, out_cap, &u, "{", 1) < 0) return -1;
        if (json_emit_str(out, out_cap, &u, "type", -1) < 0) return -1;
        if (json_emit_raw(out, out_cap, &u, ":", 1) < 0) return -1;
        if (json_emit_str(out, out_cap, &u, "identity", -1) < 0) return -1;
        if (json_emit_raw(out, out_cap, &u, ",", 1) < 0) return -1;
        if (json_emit_str(out, out_cap, &u, "data", -1) < 0) return -1;
        if (json_emit_raw(out, out_cap, &u, ":", 1) < 0) return -1;
    }

    #define KV(k, v) do { \
        if (json_emit_raw(out, out_cap, &u, sep, 1) < 0) return -1; \
        if (json_emit_str(out, out_cap, &u, (k), -1) < 0) return -1; \
        if (json_emit_raw(out, out_cap, &u, ":", 1) < 0) return -1; \
        if (json_emit_str(out, out_cap, &u, (v), -1) < 0) return -1; \
        sep = ","; \
    } while (0)

    const char *sep = "{";
    KV("edge_version",   BRIDGE_VERSION);
    KV("os",             id.os);
    KV("arch",           id.arch);
    KV("hostname",       id.hostname);
    KV("kernel",         id.kernel);
    KV("distro",         id.distro);
    KV("distro_version", id.distro_version);
    KV("deviceType",     id.device_type);
    KV("user",           id.user);
    KV("shell",          id.shell);
    KV("home",           id.home);
    KV("cwd",            id.cwd);
    if (id.machine_id[0]) KV("machine_id", id.machine_id);
    if (id.cores[0])      KV("cores",      id.cores);
    if (id.screen[0])     KV("screen",     id.screen);
    if (id.gpu[0])        KV("gpu",        id.gpu);
#ifdef __linux__
    // Keep the display GPU intact for locality matching on hybrid laptops.
    if (access("/usr/bin/nvidia-smi", X_OK) == 0) {
        FILE *g = popen("/usr/bin/timeout 2 /usr/bin/nvidia-smi --query-gpu=memory.total,name --format=csv,noheader,nounits 2>/dev/null", "r");
        if (g) {
            char line[256], name[128], best[128], mib[16];
            unsigned total = 0, size;
            while (fgets(line, sizeof line, g)) {
                if (sscanf(line, "%u, %127[^\r\n]", &size, name) == 2 && size > total) {
                    total = size;
                    snprintf(best, sizeof best, "%s", name);
                }
            }
            pclose(g);
            if (total) {
                snprintf(mib, sizeof mib, "%u", total);
                KV("computeGpu", best);
                KV("vramMiB", mib);
            }
        }
    }
#endif
    // Capability: RUN understands background/backgroundOnPark (bg_task.h).
    // Older bridges ignore the fields and run in the foreground.
    if (json_emit_raw(out, out_cap, &u, ",\"backgroundTasks\":true", 23) < 0) return -1;
    // Capability: preview:tcp_* frames (preview_tcp.h).
    if (json_emit_raw(out, out_cap, &u, ",\"previewTcp\":true", 18) < 0) return -1;
    {
        char mf[64];
        int mn = snprintf(mf, sizeof mf, ",\"maxFrame\":%d,\"signedCommands\":true", BRIDGE_MAX_RECV_FRAME);
        if (json_emit_raw(out, out_cap, &u, mf, (size_t)mn) < 0) return -1;
    }
    if (g_identity_cloud_ssh && strcmp(id.device_type, "PC") == 0 &&
        json_emit_raw(out, out_cap, &u, ",\"cloudSsh\":true", 16) < 0) return -1;
    if (json_emit_raw(out, out_cap, &u, "}", 1) < 0) return -1;

    if (!top_level && json_emit_raw(out, out_cap, &u, "}", 1) < 0) return -1;
    if (u + 1 >= out_cap) return -1;
    out[u] = '\0';
    #undef KV
    return (int)u;
}
