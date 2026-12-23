// CLI subcommands: login / logout / enroll / whoami / help.
#ifndef BRIDGE_SUBCMD_H
#define BRIDGE_SUBCMD_H

#include <stddef.h>
extern const char *USAGE_MAIN;

// cmd_login returns CMD_RC_HELP on `-h/--help` so main() can skip the daemon.
enum { CMD_RC_HELP = 2 };

int  cmd_login(int argc, char **argv);
// Pick the credential profile: explicit --profile wins, else a local --host
// means "dev" (mirrors the daemon), else TODOFORAI_PROFILE (only without --host:
// it belongs to the enclosing bridge's backend), else the default.
// Returns <0 if invalid.
int  bridge_select_profile(const char *profile, const char *host);
// NULL args fall through to env / saved-creds / defaults.
int  bridge_login_run(const char *device_name, const char *token,
                      const char *host, const char *port_s);
int  cmd_logout(int argc, char **argv);
int  cmd_enroll(int argc, char **argv);
int  cmd_whoami(int argc, char **argv);
// `<bridge> __adb connect|pair|disconnect …` (adb() shim target).
int  cmd_adb(int argc, char **argv);
// shell_cli.c — both go through the daemon's loopback shell relay (shell_relay.h).
// `<bridge> __live` (tail() shim): tee stdin→stdout, lines also to the chat block.
int  cmd_live(int argc, char **argv);
// `tfa-cat`: cat that attaches images/PDFs to the running bash block. POSIX:
// argv[0] dispatch via the ~/.todoforai/tools/bin/tfa-cat symlink; Windows:
// the tfa-cat() shell function → `<bridge> __cat`.
int  cmd_cat(int argc, char **argv);
// `tfa-acp`: a local ACP agent's stdio piped to the TODOforAI agent (POSIX); dispatched like tfa-cat.
int  cmd_acp(int argc, char **argv);
// `bash` as an ACP agent finds it (first on its PATH, below ~/.todoforai): its terminal commands run in a bridge PTY.
#define ACP_SHELL_DIR "tools/acp"
int  cmd_acp_bash(int argc, char **argv);
// `tfa-skill`: a skill's files on this machine (shell_cli.c); dispatched like tfa-cat.
int  cmd_skill(int argc, char **argv);
// The built-in `tfa-*` CLIs (BRIDGE_CLI_NAMES): argv to the backend, which runs
// the command and answers exit code + output (shell_cli.c). argv[0] = the name.
extern const char *const BRIDGE_CLI_NAMES[];   // NULL-terminated
int  bridge_cli_builtin(const char *name);
int  cmd_cli(const char *name, int argc, char **argv);
int  cli_output(int fd, const char *text, size_t n);
#ifndef _WIN32
// (Re)point ~/.todoforai/<subdir>/<name> at this binary. Idempotent, best
// effort. replace_foreign=0 leaves a file or non-bridge link there alone.
void bridge_link_tool(const char *self, const char *subdir, const char *name, int replace_foreign);
#endif
void print_help(void);

#endif
