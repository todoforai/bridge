// Standalone entry for the todoforai-bridge executable.
// The real logic lives in bridge_main() (main.c) so the bridge can also be
// linked as a static library into host apps (e.g. the Tauri frontend), which
// re-expose it under their own argv dispatch (busybox-style).
int bridge_main(int argc, char **argv);

#ifdef _WIN32
#include <windows.h>
#include <stdlib.h>

// Narrow main() loses characters before we see them. Keep the CRT's parsing,
// converting only the encoding (at most three UTF-8 bytes per UTF-16 unit).
int wmain(int argc, wchar_t **wide) {
    char **argv = calloc((size_t)argc + 1, sizeof *argv);
    if (!argv) return EXIT_FAILURE;
    for (int i = 0; i < argc; i++) {
        int cap = (int)wcslen(wide[i]) * 3 + 1;
        argv[i] = malloc(cap);
        if (!argv[i] || !WideCharToMultiByte(CP_UTF8, 0, wide[i], -1, argv[i], cap, NULL, NULL))
            return EXIT_FAILURE;
    }
    return bridge_main(argc, argv);
}
#else
int main(int argc, char **argv) {
    return bridge_main(argc, argv);
}
#endif
