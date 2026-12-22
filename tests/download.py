"""Download and staging checks extract real functions; never run the installer."""
from pathlib import Path
import errno
import os
import struct
import subprocess
import tempfile
import unittest
from protocol import extract, SETUP


class DownloadTests(unittest.TestCase):
    def run_shell(self, names, body, prepare=None, verify=None):
        if 'write_config' in names:
            names = names + ['protect_config']
        with tempfile.TemporaryDirectory(prefix='ss2022-download-') as directory:
            fixture = Path(directory) / 'fixture.sh'
            if prepare:
                prepare(fixture.parent)
            fixture.write_text(SETUP + '\n' + '\n'.join(extract(name) for name in names) + '\n' + body)
            result = subprocess.run(['bash', str(fixture)], cwd=directory, text=True,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            if verify:
                verify(fixture.parent)
        return result

    def test_unsupported_arch_before_packages_or_time_sync(self):
        result = self.run_shell(['install_flow', 'detect_arch'], r'''
check_systemd() { :; }; detect_os() { printf debian; }; uname() { printf unsupported; }
check_dependencies() { touch packages; }; enable_time_sync() { touch clock; }
load_config() { printf '8388\tkey\tmethod\n'; }; validate_existing_config_values() { :; }
check_service_port() { :; }
if (install_flow false); then exit 80; fi
[[ ! -e packages && ! -e clock ]]
''')
        self.assertIn('不支持的CPU架构', result.stderr)

    def test_busy_port_after_stop_precedes_binary_replacement(self):
        self.run_shell(['install_flow'], r'''
check_systemd() { :; }; detect_os() { printf debian; }; detect_arch() { printf aarch64; }
check_dependencies() { :; }; check_service_port() { :; }; enable_time_sync() { :; }
prepare_download() { :; }; backup_install_state() { touch was-active; }
systemctl() { [[ $1 == stop ]] && touch stopped; }; stop_residual_processes() { :; }
check_port_available() { if [[ -e stopped ]]; then touch busy; exit 1; fi; }
download_and_install() { touch replaced; }
if (install_flow true 8388 key method 1.25.0); then exit 80; fi
[[ -e busy && ! -e replaced ]]
''')

    def test_failed_preparation_never_stops_or_snapshots_service(self):
        self.run_shell(['install_flow'], r'''
load_config() { printf '8388\tkey\tmethod\n'; }
validate_existing_config_values() { :; }
check_systemd() { :; }
detect_os() { printf debian; }
check_dependencies() { :; }
enable_time_sync() { :; }
detect_arch() { printf aarch64; }
get_latest_version() { printf 1.25.0; }
prepare_download() { printf 'prepare\n' >> calls; return 1; }
backup_install_state() { touch snapshotted; }
systemctl() { touch service-touched; }
stop_residual_processes() { touch processes-touched; }
download_and_install() { touch installed; }
create_systemd_service() { :; }
manage_service() { :; }
if (install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 1.25.0); then exit 80; fi
[[ $(cat calls) = prepare && ! -e snapshotted && ! -e service-touched && ! -e processes-touched && ! -e installed ]]
''')
    def test_download_before_snapshot_before_stop(self):
        self.run_shell(['install_flow'], r'''
check_systemd() { :; }
detect_os() { printf debian; }
check_dependencies() { :; }
enable_time_sync() { :; }
detect_arch() { printf aarch64; }
prepare_download() { printf 'prepare\n' >> calls; }
backup_install_state() { printf 'snapshot\n' >> calls; touch "$TMP_DIR/was-active"; }
systemctl() { [[ "$1" != stop ]] || printf 'stop\n' >> calls; }
stop_residual_processes() { printf 'processes\n' >> calls; }
download_and_install() { printf 'install\n' >> calls; }
manage_service() { :; }
load_config() { printf '8388\tkey\tmethod\n'; }
protect_config() { :; }
validate_existing_config_values() { :; }
touch "$SYSTEMD_SERVICE_FILE" "$BINARY_PATH"
(install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 1.25.0) || exit 80
[[ $(cat calls) = $'prepare\nsnapshot\nstop\nprocesses\ninstall' ]]
''')

    def test_active_stale_unit_stops_before_replacement_and_reloads_once(self):
        self.run_shell(['install_flow', 'check_service_port'], r'''
check_systemd() { :; }
detect_os() { printf debian; }
check_dependencies() { :; }
enable_time_sync() { :; }
detect_arch() { printf aarch64; }
prepare_download() { :; }
backup_install_state() { touch "$TMP_DIR/was-active"; }
touch "$SYSTEMD_SERVICE_FILE"
systemctl() {
    printf '%s\n' "$*" >> calls
    if [[ "$1" = stop ]]; then
        [[ $(<"$SYSTEMD_SERVICE_FILE") = OLD ]] || exit 81
        touch stopped
    elif [[ "$1" = daemon-reload ]]; then
        [[ -e stopped && $(<"$SYSTEMD_SERVICE_FILE") = NEW ]] || exit 81
    fi
}
stop_residual_processes() { [[ -e stopped ]] || exit 81; }
download_and_install() { [[ $(<"$SYSTEMD_SERVICE_FILE") = OLD ]] || exit 81; printf program > "$BINARY_PATH"; }
create_systemd_service() { printf NEW > "$SYSTEMD_SERVICE_FILE"; systemctl daemon-reload; }
manage_service() { :; }
load_config() { printf '8388\tkey\tmethod\n'; }
protect_config() { :; }
validate_existing_config_values() { :; }
printf OLD > "$SYSTEMD_SERVICE_FILE"
(install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 1.25.0) || exit 80
[[ $(<calls) = $'stop ss-rust\ndaemon-reload' && $(<"$SYSTEMD_SERVICE_FILE") = NEW ]]
''')

    def test_retained_low_port_rejected_before_rebuilding_stale_root_unit(self):
        result = self.run_shell(['install_flow', 'check_service_port'], r'''
detect_arch() { printf aarch64; }
check_systemd() { :; }; detect_os() { printf debian; }; check_dependencies() { :; }
systemctl() { if [[ "$1" = --version ]]; then printf 'systemd 219\n'; else touch service-touched; return 91; fi; }
load_config() { printf '443\tkey\tmethod\n'; }; validate_existing_config_values() { :; }
enable_time_sync() { touch time-sync-touched; return 91; }
printf 'User=root\n' > "$SYSTEMD_SERVICE_FILE"
if (install_flow false '' '' "$DEFAULT_ENCRYPTION_METHOD" 1.25.0); then exit 80; fi
[[ ! -e service-touched && ! -e time-sync-touched && $(<"$SYSTEMD_SERVICE_FILE") = 'User=root' ]]
''')
        self.assertIn('不支持非特权用户监听低端口', result.stderr)

    def test_config_failure_cleans_secret_staging(self):
        for fault in ('invalid-original', 'empty-original', 'multi-original', 'jq-write', 'metadata', 'rename'):
            with self.subTest(fault=fault):
                self.run_shell(['write_config'], 'FAULT=' + fault + r'''
mkdir -p "$INSTALL_DIR"
printf '{"server_port":8388,"password":"old","method":"old"}\n' > "$CONFIG_PATH"
chmod 600 "$CONFIG_PATH"
[[ "$FAULT" != invalid-original ]] || printf invalid > "$CONFIG_PATH"
[[ "$FAULT" != empty-original ]] || : > "$CONFIG_PATH"
[[ "$FAULT" != multi-original ]] || printf 'null\n' >> "$CONFIG_PATH"
cp "$CONFIG_PATH" expected
jq() { if [[ "$FAULT" = jq-write ]]; then printf partial; return 1; fi; command jq "$@"; }
cp() { [[ "$FAULT" != metadata ]] || return 1; command cp "$@"; }
mv() { [[ "$FAULT" != rename ]] || return 1; command mv "$@"; }
if (write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm); then exit 80; fi
cmp expected "$CONFIG_PATH"
[[ -z $(compgen -G "$CONFIG_PATH.tmp.*") ]]
''')

    def test_atomic_install_failure_cleans_owned_staging(self):
        for fault in ('install', 'binary-rename', 'version-write', 'version-rename'):
            with self.subTest(fault=fault):
                self.run_shell(['download_and_install'], 'FAULT=' + fault + r'''
mkdir -p config
printf old-program > "$BINARY_PATH"
printf '1.0.0\n' > "$VERSION_FILE"
printf new-program > verified
PREPARED_BINARY="$PWD/verified"
install() { [[ "$FAULT" != install ]] || return 1; command install "$@"; }
chmod() { [[ "$FAULT" != version-write ]] || return 1; command chmod "$@"; }
chown() { :; }
mv() {
    if [[ "$FAULT" = binary-rename && "${@: -1}" = "$BINARY_PATH" ]] ||
       [[ "$FAULT" = version-rename && "${@: -1}" = "$VERSION_FILE" ]]; then return 1; fi
    command mv "$@"
}
if (download_and_install 1.25.0); then exit 80; fi
[[ -z $(compgen -G "$BINARY_PATH.new.*") && -z $(compgen -G "$VERSION_FILE.new.*") ]]
''')

    def test_atomic_replacements_reject_directory_targets(self):
        for target in ('binary', 'version', 'config'):
            with self.subTest(target=target):
                self.run_shell(['download_and_install', 'write_config'], 'TARGET=' + target + r'''
mkdir -p "$INSTALL_DIR"
printf new-program > verified
PREPARED_BINARY="$PWD/verified"
chown() { :; }
case "$TARGET" in
    binary) dest=$BINARY_PATH;;
    version) dest=$VERSION_FILE;;
    config) dest=$CONFIG_PATH;;
esac
mkdir "$dest"
printf keep > "$dest/control"
warn() { printf '%s\n' "$1" >&2; }
if [[ "$TARGET" = config ]]; then
    if (write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm) 2>error.log; then exit 80; fi
    grep -q '配置路径不是普通文件' error.log
else
    if (download_and_install 1.25.0) 2>error.log; then exit 80; fi
    grep -q '替换程序失败\|写入版本失败' error.log
fi
[[ $(<"$dest/control") = keep && $(find "$dest" -type f | wc -l) = 1 ]]
[[ -z $(compgen -G "$dest.*.*") ]]
''')

    def test_service_alone_can_read_fresh_config(self):
        import pwd
        service = pwd.getpwnam('nobody')
        for mask in ('022', '077'):
            with self.subTest(mask=mask):
                def verify(root):
                    # Drop credentials inside a traversable model of /etc, not above private scratch.
                    root.chmod(0o755)
                    for uid, allowed in ((service.pw_uid, True), (12345, False)):
                        result = subprocess.run(['bash', '-c', 'test -r config/config.json && test ! -w config/config.json && test ! -w config && cat config/config.json >/dev/null'],
                                                cwd=root, user=uid, group=service.pw_gid, extra_groups=[])
                        self.assertEqual(result.returncode == 0, allowed, (mask, uid))
                        if not allowed:
                            self.assertNotEqual(subprocess.run(['test', '-r', 'config/config.json'], cwd=root,
                                                user=uid, group=service.pw_gid, extra_groups=[]).returncode, 0)
                self.run_shell(['download_and_install', 'write_config'], 'umask '+mask+r'''
printf new-program > verified
PREPARED_BINARY="$PWD/verified"
touch "$TMP_DIR/had-no-install-dir"
download_and_install 1.25.0
write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm true
''', verify=verify)

    def test_custom_owner_and_effective_service_uid(self):
        self.run_shell(['write_config'], r'''
mkdir -m 755 "$INSTALL_DIR"
touch "$SYSTEMD_SERVICE_FILE"
systemctl() { [[ $* == 'show ss-rust --property=User' ]] || exit 99; printf 'User=daemon\n'; }
printf '{}\n' > "$CONFIG_PATH"
chmod 644 "$CONFIG_PATH"
write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm
[[ $(stat -c '%u:%g:%a' "$CONFIG_PATH") == 0:0:640 ]]
getfacl -cpn "$CONFIG_PATH" | grep -Fx "user:$(id -u daemon):r--"
[[ $(stat -c '%u:%g:%a' "$INSTALL_DIR") == 0:0:755 ]]
setfacl -b "$CONFIG_PATH"
chown 12345:12346 "$CONFIG_PATH"
chmod 640 "$CONFIG_PATH"
write_config 8390 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm
[[ $(stat -c '%u:%g:%a' "$CONFIG_PATH") == 12345:12346:640 ]]
''')

    def test_config_edit_preserves_restricted_mode(self):
        self.run_shell(['write_config'], r'''
mkdir -p "$INSTALL_DIR"
printf '{"server":"127.0.0.1","custom":true}\n' > "$CONFIG_PATH"
chmod 600 "$CONFIG_PATH"
write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm
[[ $(stat -c %a "$CONFIG_PATH") = 600 ]] || { printf 'config mode widened\n' >&2; exit 80; }
jq -e '.server=="127.0.0.1" and .custom and .server_port==8389' "$CONFIG_PATH" >/dev/null
''')

    def test_config_edit_preserves_named_acl(self):
        name = 'system.posix_acl_access'
        # Linux POSIX ACL xattr: owner rw, named UID r, owning group none,
        # mask r, other none. This requires no external setfacl binary.
        acl = struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in (
            (1, 6, 0xffffffff), (2, 4, 65534), (4, 0, 0xffffffff),
            (16, 4, 0xffffffff), (32, 0, 0xffffffff),
        ))

        def prepare(root):
            config = root / 'config/config.json'
            config.parent.mkdir()
            config.write_text('{}\n')
            try:
                os.setxattr(config, name, acl)
            except OSError as exc:
                if exc.errno == errno.EOPNOTSUPP:
                    self.skipTest('fixture filesystem does not support POSIX ACLs')
                raise

        def verify(root):
            config = root / 'config/config.json'
            self.assertIn(name, os.listxattr(config))
            self.assertEqual(os.getxattr(config, name), acl)

        self.run_shell(['write_config'], r'''
write_config 8389 AAAAAAAAAAAAAAAAAAAAAA== 2022-blake3-aes-128-gcm
jq -e '.server_port == 8389' "$CONFIG_PATH" >/dev/null
''', prepare=prepare, verify=verify)

    def test_prepared_archive_is_verified_before_use(self):
        for fault in ('none', 'no-newline', 'crlf', 'download', 'checksum', 'missing', 'unrunnable', 'wrong-version'):
            with self.subTest(fault=fault):
                self.run_shell(['prepare_download'], 'FAULT=' + fault + r'''
mkdir payload
printf '#!/bin/sh\nprintf "shadowsocks 1.25.0\\n"\n' > payload/ssserver
case "$FAULT" in
    unrunnable) printf '#!/bin/sh\nexit 7\n' > payload/ssserver;;
    wrong-version) printf '#!/bin/sh\nprintf "shadowsocks 1.0.0\\n"\n' > payload/ssserver;;
    missing) mv payload/ssserver payload/other;;
esac
tar -cJf payload.tar.xz -C payload .
# Production assets have top-level names, not ./ prefixes.
if [[ "$FAULT" != missing ]]; then tar -cJf payload.tar.xz -C payload ssserver; fi
sha256sum payload.tar.xz > payload.sha256
if [[ "$FAULT" = no-newline || "$FAULT" = crlf ]]; then
    read -r digest _ < payload.sha256
    if [[ "$FAULT" = no-newline ]]; then printf '%s' "$digest"; else printf '%s\r\n' "$digest"; fi > payload.sha256
fi
[[ "$FAULT" != checksum ]] || printf '%064d  payload.tar.xz\n' 0 > payload.sha256
download_file() {
    [[ "$FAULT" != download ]] || return 1
    if [[ "$2" = *.sha256 ]]; then cp payload.sha256 "$1"; else cp payload.tar.xz "$1"; fi
}
PREPARED_BINARY=stale
if [[ "$FAULT" = none || "$FAULT" = no-newline || "$FAULT" = crlf ]]; then
    prepare_download 1.25.0 aarch64-unknown-linux-musl
    [[ -x "$PREPARED_BINARY" && $("$PREPARED_BINARY" --version) = 'shadowsocks 1.25.0' ]]
else
    if (prepare_download 1.25.0 aarch64-unknown-linux-musl); then exit 80; fi
fi
[[ ! -e "$BINARY_PATH" && ! -e "$VERSION_FILE" && ! -e "$CONFIG_PATH" ]]
''')

    def test_menu_exit_cleans_only_its_release_on_success_or_failure(self):
        self.run_shell(['prepare_download', 'on_exit'], r'''
BACKUP_ACTIVE=false INSTALL_COMMITTED=false
mkdir release.keep; touch KEEP
printf '#!/bin/sh\necho shadowsocks 1.25.0\n' > ssserver
tar -cJf payload.tar.xz ssserver; sha256sum payload.tar.xz > payload.sha256
download_file() {
    [[ $mode != fail ]] || return 1
    if [[ $2 = *.sha256 ]]; then cp payload.sha256 "$1"; else cp payload.tar.xz "$1"; fi
}
for mode in ok fail; do
    rc=0
    (trap on_exit EXIT; prepare_download 1.25.0 aarch64-unknown-linux-musl) || rc=$?
    if [[ $mode == ok ]]; then [[ $rc == 0 ]]; else [[ $rc != 0 ]]; fi
    [[ -f KEEP && $(compgen -G 'release.*') == release.keep ]]
done
''')

    def test_old_extraction_cannot_satisfy_missing_member(self):
        self.run_shell(['prepare_download'], r'''
printf '#!/bin/sh\nprintf "shadowsocks 1.25.0\\n"\n' > "$TMP_DIR/ssserver"
chmod 755 "$TMP_DIR/ssserver"
printf unrelated > other
tar -cJf payload.tar.xz other
sha256sum payload.tar.xz > payload.sha256
download_file() { if [[ "$2" = *.sha256 ]]; then cp payload.sha256 "$1"; else cp payload.tar.xz "$1"; fi; }
if (prepare_download 1.25.0 aarch64-unknown-linux-musl); then exit 80; fi
[[ ! -e "$BINARY_PATH" && ! -e "$VERSION_FILE" ]]
''')


if __name__ == '__main__':
    unittest.main(verbosity=2)
