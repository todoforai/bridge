// Standalone entry for the todoforai-bridge executable.
// The real logic lives in bridge_main() (main.c) so the bridge can also be
// linked as a static library into host apps (e.g. the Tauri frontend), which
// re-expose it under their own argv dispatch (busybox-style).
int bridge_main(int argc, char **argv);

#ifdef _WIN32
// The CRT hands main() argv in the ANSI code page (CP1250/1252…), so a `·` or
// `é` in `tfa-show --title "…"` arrived as a lone 0xB7 byte — invalid UTF-8,
// stored as U+FFFD. Rebuild argv as UTF-8 from the UTF-16 command line, and
// print UTF-8 to the console (else the OEM code page, e.g. CP852, garbles it;
// restored at exit since the setting is console-wide).
#include <windows.h>
#include <shellapi.h>
#include <stdlib.h>

static UINT saved_out_cp;
static void restore_out_cp(void) { SetConsoleOutputCP(saved_out_cp); }

static char **utf8_argv(int *argc) {
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), argc);
    if (!w) return NULL;
    char **a = calloc((size_t)*argc + 1, sizeof *a);
    for (int i = 0; a && i < *argc; i++) {
        int n = WideCharToMultiByte(CP_UTF8, 0, w[i], -1, NULL, 0, NULL, NULL);
        if (n <= 0 || !(a[i] = malloc((size_t)n))) { a = NULL; break; }  // leaks on OOM: we're exiting anyway
        WideCharToMultiByte(CP_UTF8, 0, w[i], -1, a[i], n, NULL, NULL);
    }
    LocalFree(w);
    return a;
}
#endif

int main(int argc, char **argv) {
#ifdef _WIN32
    int wargc;
    char **wargv = utf8_argv(&wargc);
    if (wargv) { argc = wargc; argv = wargv; }
    if ((saved_out_cp = GetConsoleOutputCP()) && saved_out_cp != CP_UTF8 && SetConsoleOutputCP(CP_UTF8))
        atexit(restore_out_cp);
#endif
    return bridge_main(argc, argv);
}
