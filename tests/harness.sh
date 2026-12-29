#!/bin/bash
# shellcheck disable=SC2034 # Globals are consumed by extracted real functions.
set -euo pipefail
ROOT="${SS_TEST_ROOT:?}"
RUN="$ROOT/runs/$1"
# shellcheck disable=SC1091 # Generated from reviewed functions in build_harness.py.
source "$ROOT/actual-functions.sh"
TMP_DIR="$RUN/tmp"; INSTALL_DIR="$RUN/config"; BINARY_PATH="$RUN/bin/ss-rust"; CONFIG_PATH="$INSTALL_DIR/config.json"; VERSION_FILE="$INSTALL_DIR/ver.txt"; SYSTEMD_SERVICE_FILE="$RUN/system/ss-rust.service"
BACKUP_ACTIVE=false; INSTALL_COMMITTED=false
DEFAULT_ENCRYPTION_METHOD=2022-blake3-aes-128-gcm
DEFAULT_PORT=8388; AES_KEY_BYTES=16; CHACHA_KEY_BYTES=32; MIN_PORT=1; MAX_PORT=65535
SERVICE_START_ATTEMPTS=5; SERVICE_START_WAIT=0
C_RESET=''; C_RED=''; C_GREEN=''; C_YELLOW=''; C_BLUE=''; C_CYAN=''; C_MAGENTA=''
# Every mutable filesystem operand is constrained to this scratch case.
guard_paths() { local a; for a in "$@"; do [[ "$a" != /* || "$a" == "$RUN/"* ]] || { printf 'UNSAFE PATH: %s\n' "$a" >&2; exit 99; }; done; }
rm() { guard_paths "$@"; command rm "$@"; }
cp() { guard_paths "$@"; if [[ ( "$CASE" == backup_failure && "$*" == *old-config* ) || ( "$CASE" == restore_failure && "$2" == "$TMP_DIR/old-config" ) ]]; then return 1; fi; command cp "$@"; }
install() { guard_paths "$@"; if [[ "$CASE" == restore_failure && "$*" == *old-config* ]]; then return 1; fi; command install "$@"; }
mv() {
 guard_paths "$@"
 if [[ "${2:-}" == "$CONFIG_PATH.tmp."* ]]; then
  case "$CASE" in
   modify_write_failure) return 1 ;;
   modify_rename_completed) command mv "$@" || return; : > "$RUN/renamed"; return 143 ;;
  esac
 fi
 command mv "$@"
}
chmod() { guard_paths "$@"; command chmod "$@"; }
chown() { guard_paths "$@"; command chown "$@"; }
mkdir() { guard_paths "$@"; command mkdir "$@"; }
rmdir() { guard_paths "$@"; command rmdir "$@"; }
find() { guard_paths "$@"; command find "$@"; }
mktemp() { guard_paths "$@"; command mktemp "$@"; }
# No host services, processes, packages or network may be contacted.
systemctl() {
 printf '%s\n' "$*" >> "$RUN/systemctl.log"
 case "$1" in
 is-active)
   if [[ "$CASE" == transient_active ]]; then
     local n=0; [[ ! -f "$RUN/probes" ]] || n=$(<"$RUN/probes")
     n=$((n+1)); printf '%s\n' "$n" > "$RUN/probes"
     [[ $n -le 2 ]]
   elif [[ "$CASE" == inactive_after_restart ]]; then return 3
   else [[ -f "$RUN/active" ]]; fi ;;
 show) if [[ "$*" = *property=User* ]]; then
   if [[ $CASE = legacy_* ]]; then printf 'User=nobody\n'; else printf 'User=root\n'; fi
 elif [[ "$*" = *ActiveState* ]]; then
   if [[ -f "$RUN/active" ]]; then printf 'ActiveState=active\n'; else printf 'ActiveState=inactive\n'; fi
 else printf 'MainPID=4242\n'; fi ;;
 is-enabled) if [[ -f "$RUN/enabled" ]]; then printf 'enabled\n'; else printf 'disabled\n'; return 1; fi ;;
 stop)
   if [[ "$CASE" == stale_unit_install_failure && ! -e "$SYSTEMD_SERVICE_FILE" ]]; then
     : > "$RUN/stop-missing-unit"; return 1
   fi
   [[ "$CASE" != fresh_stop_failure ]] || return 1
   command rm -f "$RUN/active" ;;
 disable) command rm -f "$RUN/enabled" ;;
 enable) : > "$RUN/enabled" ;;
 start|restart)
   if [[ "$CASE" == stale_unit_install_failure && ! -f "$BINARY_PATH" ]]; then return 1; fi
   if [[ "$CASE" == legacy_rollback || "$CASE" == restart_failure || "$CASE" == fresh_restart_failure || "$CASE" == restore_failure || "$CASE" == modify_restart_failure || "$CASE" == mode_rollback || "$CASE" == linked_unit_rollback ]]; then
     if [[ ! -f "$RUN/restart-failed" ]]; then : > "$RUN/restart-failed"; command rm -f "$RUN/active"; return 1; fi
   fi
   : > "$RUN/active" ;;
 daemon-reload|reset-failed|status) return 0 ;;
 *) printf 'unhandled systemctl %s\n' "$*" >&2; return 99 ;;
 esac
}
pgrep() { printf '%s\n' "$*" >> "$RUN/pgrep.log"; if [[ "$CASE" == pgrep_failure ]]; then return 2; else [[ -f "$RUN/orphan" ]] || return 1; printf '4243\n'; fi; }
pkill() { printf '%s\n' "$*" >> "$RUN/pkill.log"; command rm -f "$RUN/orphan"; }
readlink() { if [[ "$CASE" == foreign_process || "$CASE" == wrong_main ]]; then printf "/other/program\n"; else printf "%s\n" "$BINARY_PATH"; fi; }
kill() { printf "%s\n" "$*" >> "$RUN/kill.log"; [[ "$CASE" != kill_failure ]] || return 1; [[ "$CASE" != stubborn_process ]] || return 0; command rm -f "$RUN/orphan"; }
journalctl() { printf 'mock journal\n'; }
sleep() { printf 'sleep %s\n' "$*" >> "$RUN/actions.log"; :; }
apt-get() { printf 'FORBIDDEN apt\n' >&2; exit 99; }
yum() { exit 99; }; curl() { exit 99; }; wget() { exit 99; }
detect_os() { printf debian; }; detect_arch() { printf aarch64; }
check_dependencies() { :; }; enable_time_sync() { printf 'time-sync\n' >> "$RUN/actions.log"; }; get_latest_version() { printf '%s\n' "${TEST_LATEST_VERSION:-2.0.0}"; }
prepare_download() { printf 'prepare\n' >> "$RUN/actions.log"; [[ "$CASE" != download_failure ]]; }
validate_version() { :; }; view_config() { :; }
check_port_available() {
 if [[ -f "$RUN/active" ]]; then
  printf 'busy %s\n' "$1" >> "$RUN/ports"
  if [[ $CASE = interactive_* && ( $1 = 8388 || $1 = 8391 ) ]]; then error "端口 $1 已被占用"; fi
 else
  printf 'stopped %s\n' "$1" >> "$RUN/ports"
  if [[ $CASE = interactive_race ]]; then error "端口 $1 已被占用"; fi
 fi
}
download_and_install() {
 printf 'download\n' >> "$RUN/actions.log"
 [[ "$CASE" != download_failure ]] || return 1
 if [[ "$CASE" == stale_unit_install_failure ]]; then : > "$RUN/install-failed"; return 1; fi
 [[ -d $INSTALL_DIR ]] || mkdir -m 700 "$INSTALL_DIR"
 printf 'NEW_BINARY\n' > "$BINARY_PATH.new"
 mv "$BINARY_PATH.new" "$BINARY_PATH"
 printf '%s\n' "$1" > "$VERSION_FILE"
}
base64() {
 if [[ ${1:-} = --decode ]]; then printf 'decode\n' >> "$RUN/decodes"; fi
 command base64 "$@"
}
# Redirect only prompt reads; real TSV parsing still uses builtin read.
# shellcheck disable=SC2162 # Delegate the caller's original parsing options.
read() {
 if [[ "$*" != *' -p '* && "$*" != '-p '* ]]; then builtin read "$@"; return; fi
 local dest="${!#}" reply=''
 if [[ $CASE = interactive_* ]]; then
  [[ -f "$RUN/active" ]] || { printf 'prompt after stop\n' >&2; exit 98; }
  case "$dest" in
   choice) reply=y;; keep_choice) reply=n;; method_choice) reply=1;;
   port|new_port)
    if [[ $CASE = interactive_invalid_* || $CASE = interactive_repair ]]; then reply=8390
    elif [[ ! -e "$RUN/retried" ]]; then touch "$RUN/retried"; reply=8391; else reply=8388; fi;;
   password_input|new_password_input)
    if [[ $CASE = interactive_cancel ]]; then return 1; fi
    reply=AAAAAAAAAAAAAAAAAAAAAA==;;
   *) exit 99;;
  esac
 else
  case "$dest" in method_choice|new_password_input) :;; new_port|port) reply=8390;; choice|keep_choice) reply=${CONFIRM_REPLY:-y};; *) return 99;; esac
 fi
 printf -v "$dest" '%s' "$reply"
}
CASE="$1"
case "$CASE" in
 rollback_orphan_missing_unit|rollback_orphan_existing_unit)
 ( trap 'on_exit' EXIT
   backup_install_state
   printf 'NEW_BINARY\n' > "$BINARY_PATH"
   mkdir -p "$RUN/proc/4243"
   : > "$RUN/orphan"
   CASE=kill_failure
   error injected
 ) || true ;;
 stale_unit_dropin)
 command rm -f "$BINARY_PATH"
 ( trap 'on_exit' EXIT; install_flow true 8388 AAAAAAAAAAAAAAAAAAAAAA== "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 retained_dropin)
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 foreign_install)
 CASE=foreign_process
 ( trap 'on_exit' EXIT; install_flow true 8388 AAAAAAAAAAAAAAAAAAAAAA== "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 fresh_rollback)
 ( trap 'on_exit' EXIT; backup_install_state; create_systemd_service; : > "$RUN/active"; error injected ) || true ;;
 transient_active|inactive_after_restart|wrong_main)
 ( trap 'on_exit' EXIT; manage_service restart ) || true
 if systemctl is-active --quiet ss-rust; then printf 'POSTCHECK_ACTIVE\n'; else printf 'POSTCHECK_INACTIVE\n'; fi ;;
 stopped_stale_unit|stale_unit_install_failure)
 command rm -f "$BINARY_PATH"
 ( trap 'on_exit' EXIT; install_flow true 8388 AAAAAAAAAAAAAAAAAAAAAA== "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 stopped_update|older_latest)
 ( trap 'on_exit' EXIT; do_update ) || true ;;
keep_invalid_config|keep_missing_server|interactive_*)
 ( trap 'on_exit' EXIT; do_install ) || true ;;
dangling_dropin|invalid_version_path)
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 legacy_*|backup_failure|download_failure|restart_failure|restore_failure|mode_rollback|linked_unit_rollback)
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 fresh_success|fresh_restart_failure|stale_dropin_success)
 ( trap 'on_exit' EXIT; install_flow true 8388 AAAAAAAAAAAAAAAAAAAAAA== "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 fresh_stop_failure)
 ( trap 'on_exit' EXIT; backup_install_state; create_systemd_service; : > "$RUN/active"; error injected ) || true ;;
 modify_success|modify_restart_failure|modify_write_failure|modify_rename_completed)
 ( trap 'on_exit' EXIT; do_modify_config ) || true ;;
 orphan_uninstall|dropin_uninstall|normal_uninstall|pgrep_failure|kill_failure|stubborn_process|foreign_process)
 ( trap 'on_exit' EXIT; do_uninstall ) || true ;;
invalid_uninstall_confirmation)
 CONFIRM_REPLY=typo
 ( trap 'on_exit' EXIT; do_uninstall ) || true ;;
 orphan_cli_uninstall)
 ( trap 'on_exit' EXIT; run_uninstall_logic ) || true ;;
 repeated)
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true
 command rm -f "$CONFIG_PATH" "$RUN/active" "$RUN/enabled"
 CASE=download_failure
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 3.0.0 ) || true ;;
 keep_blocks_next)
 CASE=restore_failure
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true
 cp "$TMP_DIR/old-config" "$RUN/saved-snapshot"
 CASE=download_failure
 ( trap 'on_exit' EXIT; install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 3.0.0 ) || true ;;
 uninstall_install)
 ( trap 'on_exit' EXIT; do_uninstall ) || true
 ( trap 'on_exit' EXIT; install_flow true 8388 AAAAAAAAAAAAAAAAAAAAAA== "$DEFAULT_ENCRYPTION_METHOD" 2.0.0 ) || true ;;
 *) exit 99;;
esac
printf 'MENU_RETURNED\n'
