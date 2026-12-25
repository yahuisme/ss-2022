"""Live configuration consumers, all file and service operations private."""
from pathlib import Path
import subprocess
import tempfile
import unittest
from protocol import extract, SETUP


class Consumers(unittest.TestCase):
    def run_shell(self, names, body):
        with tempfile.TemporaryDirectory(prefix='ss2022-consumers-') as directory:
            root = Path(directory)
            fixture = root/'fixture.sh'
            functions = '\n'.join(extract(name) for name in names)
            fixture.write_text(SETUP+'\n'+functions+r'''
chown() { :; }
check_dependencies() { exit 99; }
systemctl() { printf 'UNEXPECTED systemctl\n' >&2; exit 99; }
kill() { exit 99; }; pkill() { exit 99; }; pgrep() { exit 99; }
apt-get() { exit 99; }; yum() { exit 99; }; curl() { exit 99; }
check_port_available() { printf '%s\n' "$*" >> "$PWD/ports"; }
'''+'\n'+body)
            subprocess.run(['bash', '-n', str(fixture)], check=True)
            result = subprocess.run(['bash', str(fixture)], cwd=root, text=True,
                                    capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
            return result

    def test_real_generation_and_modification_switch_both_directions(self):
        names = ['prompt_method', 'prompt_password', 'prompt_port', 'protect_config', 'write_config', 'validate_port', 'get_key_bytes',
                 'decode_base64', 'validate_password',
                 'validate_existing_password', 'validate_existing_config_values',
                 'load_config', 'do_modify_config', 'check_service_port']
        self.run_shell(names, r'''
key=AAAAAAAAAAAAAAAAAAAAAA==
method=$(prompt_method <<< '1')
port=$(prompt_port <<< '65535')
password=$(prompt_password "$method" <<< "$key")
write_config "$port" "$password" "$method" true
[[ $(stat -c %a "$CONFIG_PATH") = 640 ]]
jq -e '.server=="::" and .server_port==65535 and .password==$key and
       .method=="2022-blake3-aes-128-gcm" and .fast_open==false and
       .mode=="tcp_and_udp" and .timeout==300 and .no_delay==true' --arg key "$key" "$CONFIG_PATH" >/dev/null
jq '.custom={keep:true}|.dns="1.1.1.1"' "$CONFIG_PATH" > added
mv added "$CONFIG_PATH"
backup_install_state() { :; }
view_config() { :; }
manage_service() { touch wrongly-started; }
read() {
 if [[ "$*" = *' -p '* ]]; then
  case "${!#}" in method_choice) method_choice="$METHOD";; new_port) new_port='';; new_password_input) new_password_input='';; *) exit 99;; esac
 else builtin read "$@"; fi
}
for METHOD in 2 1; do
 do_modify_config
 jq -e '.server_port==65535 and .custom.keep==true and .dns=="1.1.1.1"' "$CONFIG_PATH" >/dev/null
 method=$(jq -r .method "$CONFIG_PATH")
 password=$(jq -r .password "$CONFIG_PATH")
 [[ "$method" = 2022-blake3-aes-128-gcm && "$METHOD" = 1 || "$method" = 2022-blake3-chacha20-poly1305 && "$METHOD" = 2 ]]
 validate_password "$password" "$(get_key_bytes "$method")"
done
METHOD=''
cp "$CONFIG_PATH" unchanged
do_modify_config
cmp unchanged "$CONFIG_PATH"
[[ ! -e wrongly-started && $(cat ports) = 65535 ]]
''')

    def test_modify_low_port_checks_unit_before_backup(self):
        self.run_shell(['do_modify_config', 'check_service_port'], r'''
mkdir "$INSTALL_DIR"; touch "$SYSTEMD_SERVICE_FILE" "$CONFIG_PATH"
load_config() { printf '8388\tkey\tmethod\n'; }
validate_existing_config_values() { :; }
prompt_method() { echo method; }; prompt_password() { echo key; }; prompt_port() { echo 443; }
systemctl() { case $1 in show) echo "User=$account";; --version) echo 'systemd 219';; *) exit 99;; esac; }
backup_install_state() { touch backup; exit 42; }
account=nobody
if (do_modify_config) 2>err; then exit 80; fi
[[ ! -e backup ]] && grep -q '1024-65535' err || exit 81
account=root
if (do_modify_config); then exit 82; else [[ $? == 42 && -e backup ]]; fi
''')

    def test_state_query_control_and_partial_output_failure(self):
        self.run_shell(['service_active_state'], r'''
for reply in active inactive failed; do
 systemctl() { printf 'ActiveState=%s\n' "$reply"; }
 result=$(service_active_state)
 if [[ "$reply" = active ]]; then [[ "$result" = true ]]; else [[ "$result" = false ]]; fi
done
systemctl() { printf 'ActiveState=inactive\n'; return 1; }
if service_active_state; then exit 80; fi
systemctl() { printf 'ActiveState=inactive\nActiveState=active\n'; }
if service_active_state; then exit 80; fi
''')


if __name__ == '__main__':
    unittest.main(verbosity=2)
