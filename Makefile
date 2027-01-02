CC      ?= cc

# Locate todoforai-c-core: a sibling checkout (../todoforai-c-core), same as
# sandbox-manager consumes it. A leftover vendor/ checkout is still honored for
# back-compat. If neither exists, fail loudly instead of a cryptic compiler
# "no such file".
CORE := $(if $(wildcard ../todoforai-c-core/noise),../todoforai-c-core,$(if $(wildcard vendor/todoforai-c-core/noise),vendor/todoforai-c-core,))
ifeq ($(CORE),)
$(error todoforai-c-core not found. Clone it as a sibling: git clone https://github.com/todoforai/todoforai-c-core ../todoforai-c-core)
endif

# Version string baked into the binary. Derived from git so a tag is the
# single source of truth (no hand-edited #define to drift). Falls back to
# "dev" outside a git checkout (e.g. tarball builds).
BRIDGE_VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

# Hardening (no runtime cost): stack canaries + PIE/RELRO so ASLR covers text.
HARDEN_CFLAGS = -fstack-protector-strong -fPIE
HARDEN_LD     = -pie -Wl,-z,relro,-z,now
HARDEN_LD_WIN = -Wl,--dynamicbase,--nxcompat,--high-entropy-va

CFLAGS  ?= -Os -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Werror=format -Wno-unused-function \
           -ffunction-sections -fdata-sections -fomit-frame-pointer \
           $(HARDEN_CFLAGS) \
           -DBRIDGE_VERSION=\"$(BRIDGE_VERSION)\" \
           -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login
LDFLAGS ?= -Wl,--gc-sections $(HARDEN_LD)
LIBS    ?= -lutil -lpthread

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  LDFLAGS =
  LIBS    =
endif

WEBFETCH_SRCS = webfetch.c html2md/md.c html2md/fe_tok.c html2md/charset.c
COMMON_SRCS = entry_main.c main.c pty_pool.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c env_path.c preview.c preview_ws.c preview_tcp.c jobs.c update.c policy.c grant.c ed25519/monocypher-ed25519.c cloud_ssh.c keep_awake.c bg_task.c \
       $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c
SRCS = $(COMMON_SRCS) pty_posix.c
WIN_SRCS = $(COMMON_SRCS) pty_win.c
HDRS = webfetch.h $(wildcard html2md/*.h) bg_task.h agent_browser_guard.h noise_ws.h pty.h pty_win.c identity.h identity_server.h cdp_local.h adb_relay.h shell_relay.h file_server.h subcmd.h tools.h json.h ws.h preview.h preview_ws.h preview_tcp.h jobs.h update.h policy.h grant.h ed25519/monocypher-ed25519.h cloud_ssh.h keep_awake.h \
       $(CORE)/noise/noise.h $(CORE)/noise/vendor/monocypher.h \
       $(CORE)/cli/args.h $(CORE)/cli/vendor/ketopt.h $(CORE)/login/login.h

.PHONY: all clean dev

# Dev build: dynamic glibc (~113 KiB). Smaller than release (~161 KiB) only
# because libc isn't embedded. For release-equivalent static musl, use
# `make static` or `make release-linux-x64`.
all: build/todoforai-bridge

# Stamp the resolved version into a file; rewrite (and bump mtime) only when
# it changes. Make depends on this so a HEAD bump triggers a rebuild even
# though no .c/.h changed (BRIDGE_VERSION is baked in at compile time).
# Recursive `$(shell)` trick: re-evaluate every make invocation, but only
# touch the file when content differs.
_VERSION_CHECK := $(shell mkdir -p build; \
    echo "$(BRIDGE_VERSION)" | cmp -s - build/.version-stamp 2>/dev/null \
    || echo "$(BRIDGE_VERSION)" > build/.version-stamp)

build/todoforai-bridge: $(SRCS) $(HDRS) build/.version-stamp | build
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LIBS)
	strip $@ 2>/dev/null || true

build:
	mkdir -p build

# The agent-browser guard is shipped inside the binary (written to
# ~/.todoforai/bin/shims at startup). The header is generated but committed,
# so release builds need no extra tooling; edit the .sh, then `make`.
agent_browser_guard.h: agent-browser-guard.sh
	{ echo '// Generated from agent-browser-guard.sh by make. Do not edit.'; \
	  echo 'static const char AGENT_BROWSER_GUARD_SRC[] ='; \
	  sed 's/\\/\\\\/g; s/"/\\"/g; s/^/    "/; s/$$/\\n"/' $<; echo ';'; } > $@

# Guard behaviour against a real Chrome: pin, fail-closed on loss, no local fallback.
.PHONY: test-agent-browser-guard
test-agent-browser-guard:
	sh test/test_agent_browser_guard.sh

# Static musl build via zig cc (drop-anywhere binary, no deps).
# Requires `zig` in PATH.
.PHONY: static
static: agent_browser_guard.h | build
	zig cc -target x86_64-linux-musl -static $(CFLAGS) $(HARDEN_LD) -o build/todoforai-bridge-static \
	    $(SRCS) -lutil
	strip build/todoforai-bridge-static 2>/dev/null || true

# ── Release targets ─────────────────────────────────────────────────────────
# Produce a single stripped artifact named build/todoforai-bridge-<os>-<arch>.
# Used by CI; locally requires `zig` (Linux) or Xcode clang (macOS).

.PHONY: release-linux-x64 release-linux-arm64 release-darwin-x64 release-darwin-arm64 release-windows-x64

release-linux-x64: agent_browser_guard.h | build
	zig cc -target x86_64-linux-musl -static $(CFLAGS) $(HARDEN_LD) -o build/todoforai-bridge-linux-x64 $(SRCS) -lutil
	strip build/todoforai-bridge-linux-x64 2>/dev/null || true

release-linux-arm64: agent_browser_guard.h | build
	zig cc -target aarch64-linux-musl -static $(CFLAGS) $(HARDEN_LD) -o build/todoforai-bridge-linux-arm64 $(SRCS) -lutil
	strip build/todoforai-bridge-linux-arm64 2>/dev/null || true

# macOS: link to system libc (no static option on darwin); Xcode's clang picks the SDK.
# _DARWIN_C_SOURCE re-enables BSD extensions (memmem, strcasestr, SIGWINCH)
# that _POSIX_C_SOURCE otherwise hides.
# `strip` invalidates any existing code signature, and arm64 macOS refuses to
# exec a binary whose signature is broken — so re-apply an ad-hoc signature
# after stripping. CI replaces this with a real Developer ID signature (which
# must likewise be applied after strip) before notarizing.
release-darwin-x64: agent_browser_guard.h | build
	clang -target x86_64-apple-macos11 -D_DARWIN_C_SOURCE $(CFLAGS) -o build/todoforai-bridge-darwin-x64 $(SRCS)
	strip build/todoforai-bridge-darwin-x64 2>/dev/null || true
	codesign --force --sign - build/todoforai-bridge-darwin-x64 2>/dev/null || true

release-darwin-arm64: agent_browser_guard.h | build
	clang -target arm64-apple-macos11 -D_DARWIN_C_SOURCE $(CFLAGS) -o build/todoforai-bridge-darwin-arm64 $(SRCS)
	strip build/todoforai-bridge-darwin-arm64 2>/dev/null || true
	codesign --force --sign - build/todoforai-bridge-darwin-arm64 2>/dev/null || true

# Windows: ConPTY backend (pty_win.c) + winsock (ws.c uses WSAPoll). zig cc
# bundles a recent mingw-w64.
# _WIN32_WINNT=0x0A00 unlocks CreatePseudoConsole (Win10 1809+).
release-windows-x64: agent_browser_guard.h | build
	zig cc -target x86_64-windows-gnu -municode \
	    -U_WIN32_WINNT -UNTDDI_VERSION -UWINVER \
	    -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000006 -DWINVER=0x0A00 \
	    -Wno-macro-redefined \
	    $(CFLAGS) $(HARDEN_LD_WIN) \
	    -o build/todoforai-bridge-windows-x64.exe $(WIN_SRCS) \
	    -lws2_32 -ladvapi32 -luserenv -lshell32 -lole32
	strip build/todoforai-bridge-windows-x64.exe 2>/dev/null || true

# Tests include the bridge headers with `-iquote .`, never `-I.`: that put the
# bridge's own pty.h ahead of the system <pty.h> and broke forkpty() on Linux.
# PTY helpers used by the test harnesses (pty_posix.c calls into env_path.c).
TEST_DEPS = pty_posix.c env_path.c policy.c json.c
# Full-daemon tests list json.c themselves; policy.c needs it too.
DAEMON_TEST_DEPS = pty_posix.c pty_pool.c env_path.c policy.c grant.c ed25519/monocypher-ed25519.c bg_task.c

# Windows ConPTY smoke test. Cross-compiles from Linux/macOS with `zig`, but
# the produced .exe must be RUN on a real Windows host (windows-latest in CI)
# to prove ConPTY spawn, Git Bash discovery, I/O, resize and tree-kill work.
# Same zig flags as release-windows-x64 so the test exercises the shipped ABI.
.PHONY: test-pty-win
test-pty-win: | build
	zig cc -target x86_64-windows-gnu \
	    -U_WIN32_WINNT -UNTDDI_VERSION -UWINVER \
	    -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000006 -DWINVER=0x0A00 \
	    -Wno-macro-redefined \
	    $(CFLAGS) -iquote . \
	    -o build/test-pty-win.exe test/test_pty_win.c pty_win.c env_path.c tools.c json.c policy.c \
	    -lws2_32 -ladvapi32 -luserenv -lshell32 -lole32

# test/test_bg.c for Windows (ConPTY + Git Bash); run the .exe on a Windows host.
.PHONY: test-bg-win
test-bg-win: agent_browser_guard.h | build
	zig cc -target x86_64-windows-gnu \
	    -U_WIN32_WINNT -UNTDDI_VERSION -UWINVER \
	    -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000006 -DWINVER=0x0A00 \
	    -Wno-macro-redefined \
	    $(CFLAGS) -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -o build/test-bg-win.exe test/test_bg.c $(filter-out entry_main.c main.c,$(WIN_SRCS)) \
	    -lws2_32 -ladvapi32 -luserenv -lshell32 -lole32

# test/test_run_bytes.c for Windows (ConPTY + Git Bash); run the .exe on a Windows host.
.PHONY: test-run-bytes-win
test-run-bytes-win: agent_browser_guard.h | build
	zig cc -target x86_64-windows-gnu \
	    -U_WIN32_WINNT -UNTDDI_VERSION -UWINVER \
	    -D_WIN32_WINNT=0x0A00 -DNTDDI_VERSION=0x0A000006 -DWINVER=0x0A00 \
	    -Wno-macro-redefined -DBRIDGE_VERSION='"test"' \
	    -O0 -g -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -o build/test-run-bytes-win.exe test/test_run_bytes.c $(filter-out entry_main.c main.c,$(WIN_SRCS)) \
	    -lws2_32 -ladvapi32 -luserenv -lshell32 -lole32

.PHONY: test-shell
test-shell: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-shell test/test_shell.c $(filter-out pty_posix.c,$(TEST_DEPS)) -lutil
	./build/test-shell

# bridge_pty_close must never block the single-threaded event loop.
.PHONY: test-pty-close
test-pty-close: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-pty-close test/test_pty_close.c $(TEST_DEPS) -lutil
	./build/test-pty-close

# Sentinel-scanner smoke test: spawns a real PTY with echo off, runs a few
# wrapped commands, asserts the bridge's emit/parse logic matches.
.PHONY: test-run
test-run: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-run test/test_run.c $(TEST_DEPS) -lutil
	./build/test-run

# Tool scan + custom_tools.json overlay: hidden/override/non-catalog probing.
.PHONY: test-tools
test-tools: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-tools test/test_tools.c tools.c json.c env_path.c policy.c -lpthread
	./build/test-tools

# tfa-cat / __live through the loopback shell relay (real binary as the client).
.PHONY: test-shell-relay
test-shell-relay: all | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-shell-relay \
	    -I$(CORE)/noise test/test_shell_relay.c shell_relay.c json.c ws.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil
	./build/test-shell-relay

# JSON parser: hostile nesting depth is rejected instead of recursed into.
.PHONY: test-json
test-json: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-json test/test_json.c json.c
	ulimit -s 512; ./build/test-json

# Device policy: prefix/symlink checks + Landlock jail on a real PTY child.
# Signed grants: key file, token checks, modes (grant.h).
.PHONY: test-grant
test-grant: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -o build/test-grant test/test_grant.c grant.c \
	    ed25519/monocypher-ed25519.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c policy.c json.c
	./build/test-grant

# Sign-in from a terminal goes on to pair the owner's phone. Includes subcmd.c
# with the backend replaced.
test-pair-login: | build
	$(CC) -O0 -g -w -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login -o build/test-pair-login test/test_pair_login.c grant.c \
	    ed25519/monocypher-ed25519.c $(CORE)/noise/vendor/monocypher.c $(CORE)/noise/noise.c policy.c json.c
	./build/test-pair-login

# The gate in the daemon: refused frames answer in their caller's shape, a
# grant frame opens it. Includes main.c with the Noise send shimmed.
.PHONY: test-grant-gate
test-grant-gate: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-grant-gate \
	    test/test_grant_gate.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-grant-gate

.PHONY: test-policy
test-policy: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-policy test/test_policy.c $(TEST_DEPS) -lutil
	./build/test-policy

# Loopback file streaming (file_server.c): grant, token gate, Range, CORS.
.PHONY: test-file-server
test-file-server: | build
	$(CC) -O0 -g -Wall -Wextra -DIDENTITY_SERVER_PORT=43199 -iquote . -I$(CORE)/noise -o build/test-file-server test/test_file_server.c \
	    identity_server.c file_server.c json.c ws.c policy.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lpthread
	./build/test-file-server

# Loopback CDP mux (cdp_local.c): auth, routing, probe, close propagation, grant.
.PHONY: test-cdp-local
test-cdp-local: | build
	$(CC) -O0 -g -Wall -Wextra -DIDENTITY_SERVER_PORT=43198 -iquote . -I$(CORE)/noise -o build/test-cdp-local test/test_cdp_local.c \
	    identity_server.c cdp_local.c file_server.c json.c ws.c policy.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lpthread
	./build/test-cdp-local

# E2E harness for browser-extension/test/local-cdp.e2e.ts (not run here).
.PHONY: cdp-local-harness
cdp-local-harness: | build
	$(CC) -O1 -g -Wall -Wextra -iquote . -I$(CORE)/noise -o build/cdp-local-harness test/cdp_local_harness.c \
	    identity_server.c cdp_local.c file_server.c json.c ws.c policy.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lpthread

# Off-loop jobs: the loop keeps ticking while a slow worker runs; frame
# reassembly, deadlines, slot cap and teardown reaping.
.PHONY: test-jobs
test-jobs: | build
	$(CC) -O1 -g -Wall -Wextra -iquote . -o build/test-jobs test/test_jobs.c jobs.c
	./build/test-jobs

# Native cloud SSH: validation, config render, conflicts, idempotence, and
# the real ssh-keygen / ssh -G path — all under a temp dir, never ~/.ssh.
.PHONY: test-keep-awake
# Keep-awake: idle timer, config.json round-trip, real hold (when available).
test-keep-awake: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-keep-awake test/test_keep_awake.c keep_awake.c policy.c json.c
	./build/test-keep-awake

.PHONY: test-cloud-ssh
test-cloud-ssh: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -o build/test-cloud-ssh test/test_cloud_ssh.c cloud_ssh.c json.c
	./build/test-cloud-ssh

# Preview relay: local HTTP fetch + chunked response emission, no network.
.PHONY: test-preview
test-preview: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -o build/test-preview \
	    test/test_preview.c preview.c preview_ws.c preview_tcp.c jobs.c json.c ws.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lpthread
	./build/test-preview

# Bridge-side RUN timing: spawn/warmup/run breakdown per command, no network.
.PHONY: test-timing
test-timing: | build
	$(CC) -O0 -g -Wall -iquote . -o build/test-timing test/test_timing.c $(TEST_DEPS) -lutil
	./build/test-timing

# OUTPUT frame coalescing: verbose RUN ships few, byte-exact frames, all before
# step_done. Includes main.c with the Noise send shimmed (no network).
.PHONY: test-coalesce
test-coalesce: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-coalesce \
	    test/test_coalesce.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-coalesce

# Per-RUN env exported into the PTY: the chat message/block pair is always
# export-or-unset (never inherited across steps of a persistent shell), while
# todoId/groupTag stay session-scoped. Includes main.c with the Noise send
# shimmed (no network).
.PHONY: test-runenv
test-runenv: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-runenv \
	    test/test_runenv.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-runenv

# RUN command bytes reach the shell exactly as sent (octal-literal delivery):
# heredoc CRLF / control bytes / unterminated quotes, on dash and bash.
.PHONY: test-run-bytes
test-run-bytes: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-run-bytes \
	    test/test_run_bytes.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-run-bytes
# Spawn-time init drain: with PTY echo ON (simulating ConPTY, which has no
# host-side ECHO toggle), the echoed init/wrapper and the shell prompt must be
# drained up to the ready sentinel and step output must stay byte-exact.
.PHONY: test-initdrain
test-initdrain: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-initdrain \
	    test/test_initdrain.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-initdrain

# One-shot PTY lifecycle: a RUN without sessionId must release its shell at
# STEP_DONE even after being parked (STEP_AWAITING_INPUT); a full session
# table answers with an explicit MAX_SESSIONS error. Asserts the bridge's
# child count stays flat across many one-shots.
.PHONY: test-oneshot-leak
test-oneshot-leak: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-oneshot-leak \
	    test/test_oneshot_leak.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-oneshot-leak

# Re-link: a step that settles while a reconnect is still handshaking keeps
# its STEP_DONE until the link is up (it used to be dropped unsent).
.PHONY: test-relink
test-relink: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-relink \
	    test/test_relink.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-relink

# Auto-update gating: only a supervised release build steps forward to a newer
# release. Built twice — the "a dev build never auto-updates" rule depends on
# the version baked in, so the test reads its own BRIDGE_VERSION and asserts
# the matching expectations.
.PHONY: test-update
test-update: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/cli -DBRIDGE_VERSION='"v1.5.7"' \
	    -o build/test-update test/test_update.c update.c
	./build/test-update
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/cli -DBRIDGE_VERSION='"v1.5.7-3-gabc1234-dirty"' \
	    -o build/test-update-dev test/test_update.c update.c
	./build/test-update-dev

# A/B proof of the poll-loop fix: PTY fd out of vs in the pollset (50ms → ~1ms).
.PHONY: test-pollfix
test-pollfix: | build
	$(CC) -O0 -g -Wall -iquote . -o build/test-pollfix test/test_pollfix.c $(TEST_DEPS) -lutil
	./build/test-pollfix

# Ctrl+C: `\x03` must raise SIGINT via the line discipline (VINTR), repeatably,
# without killing the persistent shell.
.PHONY: test-sigint
test-sigint: | build
	$(CC) -O0 -g -Wall -iquote . -o build/test-sigint test/test_sigint.c $(TEST_DEPS) -lutil
	./build/test-sigint

# Blocked-on-stdin detection: `read` prompts and /dev/tty getpass (sudo's path).
.PHONY: test-probe
test-probe: | build
	$(CC) -O0 -g -Wall -iquote . -o build/test-probe test/test_probe.c $(TEST_DEPS) -lutil
	./build/test-probe

# One /proc scan per probing pass, however many sessions are probed in it.
.PHONY: test-probe-share
test-probe-share: | build
	$(CC) -O0 -g -Wall -iquote . -o build/test-probe-share test/test_probe_share.c env_path.c policy.c json.c -lutil
	./build/test-probe-share

# Prompt-shaped output tail: the corroboration that stops a merely-slow command
# (macOS has no wait channel, so the probe alone cannot tell) from being parked.
# Trailing `| tail -N` strip on the RUN path: parser cases + live steps on a
# real PTY (last-N cut, prefix exit code, park shows progress).
.PHONY: test-tail-strip
test-html2md: | build
	$(CC) -O1 -g -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all \
	    -o build/test-html2md test/test_html2md.c html2md/md.c html2md/fe_tok.c html2md/charset.c
	./build/test-html2md

test-tail-strip: | build
	$(CC) -O0 -g -Wall -Wextra -Wno-unused-function -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-tail-strip \
	    test/test_tail_strip.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-tail-strip

.PHONY: test-prompt-tail
test-prompt-tail: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-prompt-tail \
	    test/test_prompt_tail.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-prompt-tail

# Awaiting-input end-to-end on the real loop: a quiet command must finish, a
# real prompt must park, and noInput must never park.
.PHONY: test-park
test-park: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-park \
	    test/test_park.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-park

# Background tasks: STEP_BACKGROUND, .output/.input files, TASK_STATE/EXIT/KILL/LIST.
.PHONY: test-bg
test-bg: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-bg \
	    test/test_bg.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-bg

# Local `run`: a loopback client runs commands through the RUN path; the frames come down its socket.
.PHONY: test-local-run
test-local-run: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -o build/test-local-run \
	    test/test_local_run.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-local-run

# Static analysis: GCC analyzer + cppcheck + clang static analyzer (if present).
# Only scans bridge sources, not vendored todoforai-c-core / monocypher.
BRIDGE_SRCS := main.c pty_pool.c noise_ws.c identity.c subcmd.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) tools.c json.c ws.c env_path.c pty_posix.c jobs.c update.c policy.c grant.c cloud_ssh.c keep_awake.c bg_task.c
ANALYZE_INCLUDES := -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login
ANALYZE_DEFS := -DBRIDGE_VERSION='"analyze"'

.PHONY: analyze analyze-gcc analyze-cppcheck analyze-scan-build
analyze: analyze-gcc analyze-cppcheck analyze-scan-build

analyze-gcc: | build
	@mkdir -p build/analysis
	@: > build/analysis/gcc-analyze.log
	@for f in $(BRIDGE_SRCS); do \
	    echo "=== $$f ===" >> build/analysis/gcc-analyze.log; \
	    $(CC) -fanalyzer -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 \
	        -Wnull-dereference -Wstrict-prototypes -Wmissing-prototypes \
	        -Wno-unused-function $(ANALYZE_DEFS) $(ANALYZE_INCLUDES) \
	        -c $$f -o /dev/null 2>> build/analysis/gcc-analyze.log; \
	done
	@echo "gcc -fanalyzer: $$(grep -c '^[^:]*:[0-9]*:[0-9]*: warning' build/analysis/gcc-analyze.log) warning(s) -> build/analysis/gcc-analyze.log"

analyze-cppcheck: | build
	@mkdir -p build/analysis
	@command -v cppcheck >/dev/null || { echo "cppcheck not installed; skipping"; exit 0; }
	@cppcheck --enable=all --inconclusive --std=c11 \
	    --suppress=missingIncludeSystem --suppress=unusedFunction \
	    --suppress=checkersReport \
	    $(ANALYZE_INCLUDES) -iquote . $(BRIDGE_SRCS) 2> build/analysis/cppcheck.log || true
	@echo "cppcheck: $$(grep -cE '^[^:]+:[0-9]+:[0-9]+:' build/analysis/cppcheck.log) finding(s) -> build/analysis/cppcheck.log"

analyze-scan-build: | build
	@mkdir -p build/analysis
	@command -v scan-build >/dev/null || { echo "scan-build not installed; skipping"; exit 0; }
	@scan-build -o build/analysis/scan-build $(CC) -O0 -g -Wall -Wextra \
	    -Wno-unused-function $(ANALYZE_DEFS) $(ANALYZE_INCLUDES) \
	    -o /tmp/_bridge_sb $(SRCS) $(LIBS) > build/analysis/scan-build.log 2>&1 || true
	@grep -E 'bug(s)? found|No bugs found' build/analysis/scan-build.log | tail -1

.PHONY: help
help:
	@echo "  make run        - Build + run bridge (production: api.todofor.ai)"
	@echo "  make run-dev    - Build + run bridge (local backend on localhost)"
	@echo "  make login      - Provision device credentials (once, production)"
	@echo "  make            - Build build/todoforai-bridge"
	@echo "  make static     - Static musl binary (zig cc)"
	@echo "  make dev        - Build + install into ~/.todoforai/bin"

# Foreground run against production. Needs `make login` once.
.PHONY: run
run: build/todoforai-bridge
	./build/todoforai-bridge

.PHONY: login
login: build/todoforai-bridge
	./build/todoforai-bridge login

# Foreground dev run against a local backend (localhost → dev profile, port 4000).
# Used by scripts/ecosystem.config.js (PM2 dev orchestrator).
.PHONY: run-dev
run-dev: build/todoforai-bridge
	./build/todoforai-bridge --host localhost

# Production backend from a local build; --kill replaces the bridge the
# desktop app spawned for this device (pm2: `pm2 start make --name bridge-prod -- run-prod`).
.PHONY: run-prod
run-prod: build/todoforai-bridge
	./build/todoforai-bridge --kill

# Local dev: build + drop into ~/.todoforai/bin/ + ensure it's on PATH + print version.
dev: build/todoforai-bridge
	install -m755 $< $(HOME)/.todoforai/bin/todoforai-bridge
	@case ":$$PATH:" in \
	    *":$(HOME)/.todoforai/bin:"*) ;; \
	    *":$(HOME)/.local/bin:"*) mkdir -p "$(HOME)/.local/bin"; \
	       ln -sf "$(HOME)/.todoforai/bin/todoforai-bridge" "$(HOME)/.local/bin/todoforai-bridge"; \
	       echo "note: linked todoforai-bridge into ~/.local/bin (already on PATH)";; \
	    *) line='export PATH="$$HOME/.todoforai/bin:$$PATH"'; \
	       case "$${SHELL##*/}" in zsh) rc="$(HOME)/.zshrc";; bash) rc="$(HOME)/.bashrc";; *) rc="$(HOME)/.profile";; esac; \
	       grep -qsF "$$line" "$$rc" 2>/dev/null || printf '\n# added by todoforai bridge (make dev)\n%s\n' "$$line" >>"$$rc"; \
	       echo "note: added ~/.todoforai/bin to PATH in $$rc — run 'source $$rc' or open a new shell";; \
	esac
	@$(HOME)/.todoforai/bin/todoforai-bridge --version

clean:
	rm -rf build

# Pre-warmed PTY pool: adopt / cd prefix / refill / reap / teardown.
.PHONY: test-pool
test-pool: | build
	$(CC) -O0 -g -Wall -Wextra -iquote . -I$(CORE)/noise -I$(CORE)/cli -I$(CORE)/login \
	    -DBRIDGE_VERSION='"test"' -DPTY_POOL_IDLE_MS=5000 -o build/test-pool \
	    test/test_pool.c noise_ws.c identity.c identity_server.c cdp_local.c adb_relay.c shell_relay.c shell_cli.c $(WEBFETCH_SRCS) file_server.c subcmd.c tools.c json.c ws.c preview.c preview_ws.c preview_tcp.c jobs.c update.c cloud_ssh.c keep_awake.c \
	    $(DAEMON_TEST_DEPS) $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c -lutil -lpthread
	./build/test-pool

build/acp-relay: test/acp_relay.c shell_relay.c json.c ws.c $(CORE)/noise/noise.c $(CORE)/noise/vendor/monocypher.c | build
	$(CC) -O2 -Wall -Wextra -iquote . -I$(CORE)/noise -o $@ $^
