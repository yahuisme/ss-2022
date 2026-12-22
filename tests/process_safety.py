import pathlib,re,subprocess,tempfile,unittest,os
SRC=(pathlib.Path(__file__).resolve().parents[1]/'install.sh').read_text()
ROOT=None
def extract(n):
 m=re.search(r'^'+n+r'\(\) \{[^\n]*\n.*?^\}',SRC,re.M|re.S)
 assert m,n
 return m[0].replace('/proc/', '${RUN}/proc/')
class Review(unittest.TestCase):
 def run_case(self,names,body):
  if {'backup_install_state','run_uninstall_logic'}.intersection(names):
   names=list(dict.fromkeys(names+['service_active_state']))
  if 'write_config' in names:
   names = names + ['protect_config']
  if 'manage_service' in names:
   names=list(dict.fromkeys(names+['wait_service_stable','service_main_pid']))
  with tempfile.TemporaryDirectory(prefix='ss2022-independent-',dir=ROOT) as d:
   setup='''set -euo pipefail
RUN="$PWD"; BINARY_PATH="$RUN/bin"; INSTALL_DIR="$RUN/config"; CONFIG_PATH="$RUN/config/cfg"; VERSION_FILE="$RUN/config/ver"; SYSTEMD_SERVICE_FILE="$RUN/unit"; TMP_DIR="$RUN/snap"
SERVICE_START_ATTEMPTS=3; SERVICE_START_WAIT=0
error() { exit "${2:-1}"; }; warn() { :; }; success() { :; }; info() { :; }
systemctl() { return 99; }; pgrep() { return 99; }; kill() { exit 99; }; pkill() { exit 99; }; apt-get() { exit 99; }; sleep() { :; }; journalctl() { :; }
readlink() { return 99; }
stop_residual_processes() { :; }
wait_service_stable() { :; }
'''
   blocks=[extract(n).replace('< /dev/tty','< /dev/null') if n == 'main_menu' else extract(n) for n in names]
   p=pathlib.Path(d)/'test.sh';p.write_text(setup+'\n'+'\n'.join(blocks)+'\n'+body)
   r=subprocess.run(['bash',str(p)],cwd=d,capture_output=True,text=True,timeout=10)
   self.assertEqual(r.returncode,0,r.stdout+r.stderr)
   return r
 def test_mainpid_legacy_output(self):
  self.run_case(['service_main_pid'], '''
systemctl() { [[ "$*" != *--value* ]] || return 1; printf 'MainPID=12\\n'; }
readlink() { printf '%s\\n' "$BINARY_PATH"; }
[[ $(service_main_pid) = 12 ]]
for reply in MainPID=0 MainPID=bad Other=12 $'MainPID=12\\nMainPID=13'; do
 systemctl() { printf '%s\\n' "$reply"; }
 if service_main_pid; then exit 80; fi
done
''')
 def test_backup_rejects_unconfirmed_active_state_without_overwriting_snapshots(self):
  for reply,status in [('',1),('ActiveState=inactive',1),('garbage',0),('ActiveState=activating',0)]:
   with self.subTest(reply=reply,status=status):
    self.run_case(['backup_install_state'],f'''REPLY={reply!r}\nSTATUS={status}\n'''+r'''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
printf recovery > "$TMP_DIR/old-config"
printf original > "$CONFIG_PATH"
printf unit > "$SYSTEMD_SERVICE_FILE"
BACKUP_ACTIVE=false INSTALL_COMMITTED=false
systemctl() {
 printf '%s\n' "$*" >> calls
 case "$1" in
  show) printf '%s\n' "$REPLY"; return "$STATUS";;
  is-active) printf '%s\n' "$REPLY"; return "$STATUS";;
  is-enabled) printf 'disabled\n'; return 1;;
  *) touch unexpected-mutation; return 0;;
 esac
}
if (backup_install_state); then exit 80; fi
[[ $(cat "$TMP_DIR/old-config") = recovery && $(cat "$CONFIG_PATH") = original ]]
[[ ! -e unexpected-mutation ]]
''')
 def test_uninstall_rejects_failed_manager_query_before_deletion(self):
  self.run_case(['run_uninstall_logic'],r'''
mkdir -p "$INSTALL_DIR"
printf original > "$CONFIG_PATH"
printf program > "$BINARY_PATH"
systemctl() { if [[ "$1" = show || "$1" = is-active ]]; then printf 'ActiveState=inactive\n'; return 1; fi; return 0; }
stop_residual_processes() { touch processes; }
cleanup_uninstall_residue() { touch cleaned; }
if (run_uninstall_logic); then exit 80; fi
[[ $(cat "$CONFIG_PATH") = original && $(cat "$BINARY_PATH") = program ]]
[[ ! -e processes && ! -e cleaned ]]
''')
 def test_uninstall_does_not_disable_active_service_after_failed_stop_without_local_unit(self):
  self.run_case(['run_uninstall_logic'],r'''
mkdir -p "$INSTALL_DIR"
printf program > "$BINARY_PATH"
systemctl() {
 case "$1" in
 show) printf 'ActiveState=active\n';;
 stop) touch stop-attempted; return 1;;
 *) touch unexpected-mutation; return 0;;
 esac
}
stop_residual_processes() { touch unexpected-mutation; }
cleanup_uninstall_residue() { touch unexpected-mutation; }
if (run_uninstall_logic); then exit 80; fi
[[ -e stop-attempted && ! -e unexpected-mutation && -f "$BINARY_PATH" ]]
''')
 def test_backup_refuses_active_state_without_local_unit(self):
  self.run_case(['backup_install_state'],r'''
mkdir -p "$TMP_DIR"
printf recovery > "$TMP_DIR/old-config"
systemctl() { [[ "$1" = show ]] || exit 81; printf 'ActiveState=active\n'; }
if (backup_install_state); then exit 80; fi
[[ $(<"$TMP_DIR/old-config") = recovery && ! -e "$TMP_DIR/was-active" ]]
''')
 def test_menu_distinguishes_partial_install_and_unknown_state(self):
  self.run_case(['main_menu','service_active_state','installed_version','validate_version'],r'''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"; touch "$BINARY_PATH"
SCRIPT_VERSION=test C_CYAN='' C_RESET='' C_YELLOW='' C_GREEN='' C_RED='' C_MAGENTA=''
cprintf() { printf "$@"; }; menu_item() { :; }; draw_divider() { :; }; read() { choice=0; }
systemctl() { echo "ActiveState=$reply"; return "$rc"; }
reply=inactive rc=1
(main_menu) > menu; grep -q '安装不完整' menu
printf '1.24.0\n' > "$VERSION_FILE"; touch "$SYSTEMD_SERVICE_FILE" "$CONFIG_PATH"
printf '#!/bin/sh\necho shadowsocks 1.25.0\n' > "$BINARY_PATH"; chmod 755 "$BINARY_PATH"
(main_menu) > menu; grep -q 'v1.25.0 (状态未知)' menu
rc=0; (main_menu) > menu; grep -q '已停止' menu
reply=active; (main_menu) > menu; grep -q '运行中' menu
''')
 def test_pending_recovery_blocks_proxy_mutations_in_actual_menu(self):
  self.run_case(['main_menu','manage_service','run_uninstall_logic','install_flow','do_install','do_update','do_modify_config'],r'''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
printf old-recovery > "$TMP_DIR/old-config"
touch "$TMP_DIR/KEEP" "$SYSTEMD_SERVICE_FILE"
printf '1.0.0\n' > "$VERSION_FILE"
printf program > "$BINARY_PATH"
printf config > "$CONFIG_PATH"
BACKUP_ACTIVE=false INSTALL_COMMITTED=false
SCRIPT_VERSION=test C_CYAN='' C_RESET='' C_YELLOW='' C_GREEN='' C_RED='' C_MAGENTA=''
cprintf() { printf "$@"; }; menu_item() { :; }; draw_divider() { :; }; clear() { :; }
info() { :; }; warn() { :; }; on_exit() { return 0; }
error() { printf 'ERROR %s\n' "$*" >&2; exit 1; }
systemctl() { printf '%s\n' "$*" >> services; case "$1" in show) echo ActiveState=inactive;; *) touch mutated; return 0;; esac; }
load_config() { touch mutated; exit 81; }
get_latest_version() { touch mutated; exit 81; }
check_systemd() { touch mutated; exit 81; }
n=0
read() {
 if [[ "$*" = *choice* ]]; then
  n=$((n+1)); case "$n" in 1) choice=6;; 2) choice=4;; 3) choice=2;; 4) choice=3;; 5) choice=1;; 6) choice=0;; *) exit 99;; esac
 fi
}
trap '[[ ! -e mutated && $(cat "$TMP_DIR/old-config") = old-recovery && -e "$TMP_DIR/KEEP" ]] && ! grep -Eq "^(start|restart|stop|disable|enable)" services || exit 80' EXIT
main_menu
'''.replace('< /dev/tty','< /dev/null'))
  # main_menu exits the fixture intentionally; assert its side-effect marker in
  # a parent EXIT trap rather than unreachable statements after main_menu.
 def test_restore_requires_stable_executable_verified_process(self):
  for stable in (False,True):
   with self.subTest(stable=stable):
    self.run_case(['restore_install_state','manage_service','service_main_pid'],f'STABLE={str(stable).lower()}\n'+r'''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
BACKUP_ACTIVE=true
for n in binary version config service; do printf 'old-%s' "$n" > "$TMP_DIR/old-$n"; done
for p in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"; do printf new > "$p"; done
touch "$TMP_DIR/was-active"
systemctl() {
 case "$1" in
  is-active)
   local n=0; [[ ! -f probes ]] || n=$(cat probes)
   printf '%s\n' "$((n+1))" > probes
   [[ "$STABLE" == true || "$n" -eq 0 ]];;
  show) printf 'MainPID=12\n';;
  *) return 0;;
 esac
}
readlink() { printf '%s\n' "$BINARY_PATH"; }
if restore_install_state; then
 [[ "$STABLE" == true ]] || exit 80
else
 [[ "$STABLE" == false ]] || exit 80
fi
[[ $(cat "$BINARY_PATH") = old-binary && -e probes ]]
''')
 def test_restore_does_not_restart_mixed_installation(self):
  for fault in ('copy', 'reload', 'stop'):
   self.run_case(['restore_install_state'], 'FAULT=' + fault + '''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
BACKUP_ACTIVE=true
touch "$TMP_DIR/was-active" "$TMP_DIR/was-enabled"
for n in binary version config service; do printf 'old-%s' "$n" > "$TMP_DIR/old-$n"; done
for p in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"; do printf new > "$p"; done
cp() { if [[ "$FAULT" = copy && "$*" = *old-config* ]]; then return 1; fi; command cp "$@"; }
systemctl() {
 case "$1" in
 stop) touch stopped; [[ "$FAULT" != stop ]];;
 daemon-reload) [[ "$FAULT" != reload ]];;
 restart|start) touch restarted;;
 *) return 0;;
 esac
}
if restore_install_state; then exit 80; fi
[[ -e stopped && ! -e restarted ]]
if [[ "$FAULT" = stop ]]; then [[ $(cat "$BINARY_PATH") = new ]]; fi
''')
 def test_enablement_scope_is_preserved(self):
  for state in ('enabled', 'enabled-runtime', 'disabled', 'static', 'indirect', 'masked', 'masked-runtime', 'linked'):
   self.run_case(['backup_install_state', 'restore_install_state'], 'ORIGINAL=' + state + '''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
BACKUP_ACTIVE=false INSTALL_COMMITTED=false
for p in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"; do printf old > "$p"; done
printf '%s' "$ORIGINAL" > enabled-state
systemctl() {
 case "$1" in
 show) printf 'ActiveState=inactive\n';;
 is-active) return 1;;
 is-enabled) cat enabled-state; [[ $(cat enabled-state) != disabled ]];;
 enable) if [[ "$*" = *--runtime* ]]; then printf enabled-runtime > enabled-state; else printf enabled > enabled-state; fi;;
 disable) printf disabled > enabled-state;;
 stop|daemon-reload) return 0;;
 *) return 99;;
 esac
}
backup_install_state
restore_install_state
[[ $(cat enabled-state) = "$ORIGINAL" ]]
''')
 def test_low_ports_require_ambient_capability_support(self):
  self.run_case(['check_service_port'], '''
systemctl() { printf 'systemd 219\\n+PAM\\n'; }
check_service_port 8388
if (check_service_port 443); then exit 80; fi
systemctl() { printf 'systemd 229\\n'; }
check_service_port 443
printf 'User=root\\n' > "$SYSTEMD_SERVICE_FILE"
systemctl() { if [[ "$1" = show ]]; then cat "$SYSTEMD_SERVICE_FILE"; else printf 'systemd 219\\n'; fi; }
check_service_port 443
printf 'User=nobody\\n' > "$SYSTEMD_SERVICE_FILE"
if (check_service_port 443); then exit 80; fi
''')
 def test_write_config_rejects_unsupported_low_port_before_mutation(self):
  self.run_case(['check_service_port', 'write_config'], '''
mkdir -p "$INSTALL_DIR"
printf '{"server_port":8388,"password":"old","method":"old"}' > "$CONFIG_PATH"
cp "$CONFIG_PATH" expected
systemctl() { printf 'systemd 219\\n'; }
if (write_config 443 key method); then exit 80; fi
cmp expected "$CONFIG_PATH"
[[ -z $(compgen -G "$CONFIG_PATH.tmp.*") ]]
''')
 def test_stale_root_unit_cannot_exempt_new_nobody_unit_from_low_port_guard(self):
  result = self.run_case(['check_service_port', 'write_config'], '''
mkdir -p "$INSTALL_DIR"
touch "$SYSTEMD_SERVICE_FILE"
systemctl() { if [[ "$1" = show ]]; then printf 'User=root\\n'; else printf 'systemd 219\\n'; fi; }
error() { printf '%s\\n' "$1" >&2; exit "${2:-1}"; }
chown() { :; }
write_config 443 key method false
cp "$CONFIG_PATH" expected
if (write_config 444 key method true); then printf 'stale root unit bypassed low-port guard\\n' >&2; exit 80; fi
cmp expected "$CONFIG_PATH"
''')
  self.assertIn('不支持非特权用户监听低端口', result.stderr)
 def test_rebuilding_unit_keeps_existing_enablement(self):
  self.run_case(['create_systemd_service'], '''
mkdir -p "$TMP_DIR"
touch "$TMP_DIR/old-service"
printf 'custom service\n' > custom.service
ln -s custom.service "$SYSTEMD_SERVICE_FILE"
systemctl() { if [[ "$1" = enable ]]; then touch enabled; fi; }
create_systemd_service
[[ -f "$SYSTEMD_SERVICE_FILE" && ! -L "$SYSTEMD_SERVICE_FILE" && ! -e enabled ]]
[[ $(< custom.service) = 'custom service' ]]
grep -Fxq "ExecStart=$BINARY_PATH -c $CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"
[[ $(stat -c %a "$SYSTEMD_SERVICE_FILE") = 644 ]]
if grep -q '^ExecReload=' "$SYSTEMD_SERVICE_FILE"; then printf 'unsupported reload directive'; exit 80; fi
''')
 def test_failed_enablement_query_aborts_before_transaction(self):
  self.run_case(['backup_install_state'], '''
mkdir -p "$TMP_DIR" "$INSTALL_DIR"
touch "$SYSTEMD_SERVICE_FILE"
BACKUP_ACTIVE=false INSTALL_COMMITTED=false
systemctl() { if [[ "$1" = is-enabled ]]; then printf unknown; return 2; elif [[ "$1" = show ]]; then printf 'ActiveState=inactive\n'; return 0; fi; return 1; }
if (backup_install_state); then exit 80; fi
[[ "$BACKUP_ACTIVE" = false && ! -e "$TMP_DIR/was-enabled" ]]
''')
 def test_mainpid_identity(self):
  self.run_case(['service_main_pid'],'''systemctl() { printf 'MainPID=12\\n'; }; readlink() { printf '%s\\n' "$BINARY_PATH"; }; [[ $(service_main_pid) == 12 ]]
readlink() { printf '%s (deleted)\\n' "$BINARY_PATH"; }; if service_main_pid; then echo 'obsolete executable passed startup check'; exit 80; fi
readlink() { printf '/foreign\\n'; }; if service_main_pid; then exit 80; fi
systemctl() { printf '0\\n'; }; if service_main_pid; then exit 80; fi
systemctl() { return 1; }; if service_main_pid; then exit 80; fi
''')
 def test_process_scan_status(self):
  self.run_case(['ss_rust_pids'],'''pgrep() { return 1; }; [[ -z $(ss_rust_pids) ]]
pgrep() { return 2; }; if ss_rust_pids; then exit 80; else [[ $? == 2 ]]; fi
pgrep() { printf '12 BAD\\n'; }; readlink() { printf /foreign; }; if ss_rust_pids; then exit 80; else [[ $? == 2 ]]; fi
''')
 def test_process_scan_mixed_identity(self):
  self.run_case(['ss_rust_pids'],'''pgrep() { printf '12\\n13\\n14\\n'; }
readlink() { case "$1" in */12/*) printf '%s' "$BINARY_PATH";; */13/*) printf /foreign;; */14/*) printf '%s (deleted)' "$BINARY_PATH";; esac; }
[[ $(ss_rust_pids) == $'12\\n14' ]]
''')
 def test_readlink_failure_live_vs_gone(self):
  self.run_case(['ss_rust_pids'],'''pgrep() { printf '12\\n'; }; readlink() { return 1; }
[[ -z $(ss_rust_pids) ]]
mkdir -p "$RUN/proc/12"
if ss_rust_pids; then exit 80; else [[ $? == 2 ]]; fi
''')
 def test_identity_recheck_before_term(self):
  self.run_case(['ss_rust_pids','stop_residual_processes'],'''pgrep() { printf '12\\n'; }
readlink() { if [[ -e "$RUN/seen" ]]; then printf /foreign; else : > "$RUN/seen"; printf '%s' "$BINARY_PATH"; fi; }
kill() { exit 80; }
stop_residual_processes
''')
 def test_term_and_recheck(self):
  self.run_case(['ss_rust_pids','stop_residual_processes'],'''pgrep() { [[ ! -e "$RUN/stopped" ]] || return 1; printf '12\\n'; }
readlink() { printf '%s' "$BINARY_PATH"; }
kill() { [[ "$*" == '-TERM 12' ]]; : > "$RUN/stopped"; }
stop_residual_processes; [[ -e "$RUN/stopped" ]]
''')
 def test_termination_fail_closed(self):
  for mode in ('killfail','stubborn'):
   self.run_case(['ss_rust_pids','stop_residual_processes'],'''mkdir -p "$RUN/proc/12"
pgrep() { printf '12\\n'; }; readlink() { printf '%s' "$BINARY_PATH"; }
kill() { return '''+('1' if mode=='killfail' else '0')+'''; }
if stop_residual_processes; then exit 80; fi
''')
 def test_pid_change_rejects_start(self):
  self.run_case(['service_main_pid','manage_service'],'''touch "$SYSTEMD_SERVICE_FILE"
systemctl() { if [[ "$1" == show ]]; then if [[ -e "$RUN/seen" ]]; then printf 'MainPID=13\\n'; else : > "$RUN/seen"; printf 'MainPID=12\\n'; fi; else return 0; fi; }
readlink() { printf '%s' "$BINARY_PATH"; }
if (manage_service restart); then exit 80; else [[ $? == 1 ]]; fi
[[ -f "$RUN/seen" ]]
''')
 def test_restore_checks_orphans_before_replacing_files(self):
  for unit in ('missing', 'present'):
   self.run_case(['ss_rust_pids', 'stop_residual_processes', 'restore_install_state'], 'UNIT=' + unit + '''
mkdir -p "$TMP_DIR" "$INSTALL_DIR" "$RUN/proc/12"
BACKUP_ACTIVE=true
for n in binary version config service; do printf 'old-%s' "$n" > "$TMP_DIR/old-$n"; done
for p in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH"; do printf new > "$p"; done
[[ "$UNIT" != present ]] || printf new-service > "$SYSTEMD_SERVICE_FILE"
pgrep() { touch scanned; printf '12\\n'; }
readlink() { printf '%s\\n' "$BINARY_PATH"; }
kill() { touch term-attempted; return 1; }
systemctl() { printf '%s\\n' "$*" >> service-calls; return 0; }
if restore_install_state; then exit 80; fi
[[ -f scanned && -f term-attempted ]]
[[ $(cat "$BINARY_PATH") = new && $(cat "$CONFIG_PATH") = new ]]
! grep -q restart service-calls 2>/dev/null
''')
 def test_restore_metadata_and_atomic_inode(self):
  self.run_case(['restore_install_state'],'''mkdir -p "$TMP_DIR" "$INSTALL_DIR"
BACKUP_ACTIVE=true
for n in binary version config service; do printf 'old-%s' "$n" > "$TMP_DIR/old-$n"; chmod 600 "$TMP_DIR/old-$n"; touch -t 202001020304 "$TMP_DIR/old-$n"; done
for p in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"; do printf new > "$p"; done
old_inode=$(stat -c %i "$BINARY_PATH")
systemctl() { return 0; }
restore_install_state
[[ $(stat -c %i "$BINARY_PATH") != "$old_inode" ]]
for pair in "binary:$BINARY_PATH" "version:$VERSION_FILE" "config:$CONFIG_PATH" "service:$SYSTEMD_SERVICE_FILE"; do n=${pair%%:*}; p=${pair#*:}; cmp "$TMP_DIR/old-$n" "$p"; [[ $(stat -c '%a %u %g %Y' "$TMP_DIR/old-$n") == $(stat -c '%a %u %g %Y' "$p") ]]; done
''')
if __name__=='__main__':unittest.main(verbosity=2)
