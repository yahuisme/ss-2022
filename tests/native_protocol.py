"""Official ssurl parser only: no server or network listener is started."""
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import urllib.parse

from protocol import extract, SETUP


class NativeProtocol(unittest.TestCase):
    def test_generated_configs_and_links_round_trip_with_official_parser(self):
        binary = os.environ.get('SSURL_TEST_BINARY')
        if not binary:
            self.skipTest('set SSURL_TEST_BINARY to a digest-verified official ssurl')
        self.assertTrue(Path(binary).is_file())
        for method, size in [('2022-blake3-aes-128-gcm', 16),
                             ('2022-blake3-chacha20-poly1305', 32)]:
            for address in ('198.51.100.10', '[2001:db8::10]'):
                with self.subTest(method=method, address=address):
                    key = base64.b64encode(bytes([251]) * size).decode()
                    with tempfile.TemporaryDirectory(prefix='ss2022-native-') as directory:
                        root = Path(directory)
                        functions = '\n'.join(extract(n) for n in ('protect_config', 'write_config', 'generate_ss_url'))
                        script = root/'fixture.sh'
                        script.write_text(SETUP+'\n'+functions+r'''
chown() { :; }
write_config 65535 "$TEST_KEY" "$TEST_METHOD"
generate_ss_url "$TEST_ADDRESS" 65535 "$TEST_KEY" "$TEST_METHOD" '测试 + node'
''')
                        result = subprocess.run(['bash', str(script)], cwd=root, capture_output=True,
                                                text=True, timeout=15, env={**os.environ,
                                                'TEST_KEY': key, 'TEST_METHOD': method,
                                                'TEST_ADDRESS': address})
                        self.assertEqual(result.returncode, 0, result.stderr)
                        link = result.stdout.strip()
                        expected = urllib.parse.urlsplit(link)
                        self.assertEqual(urllib.parse.unquote(expected.password or ''), key)
                        config = root/'config/config.json'
                        original = json.loads(config.read_text())
                        self.assertEqual(original['server'], '::')
                        parsed = subprocess.run([binary, '--encode', str(config)], capture_output=True,
                                                text=True, timeout=15)
                        self.assertEqual(parsed.returncode, 0, parsed.stderr)
                        emitted = urllib.parse.urlsplit(parsed.stdout.strip())
                        self.assertEqual(emitted.port, 65535)
                        self.assertEqual(urllib.parse.unquote(emitted.password or ''), key)
                        decoded = subprocess.run([binary, '--decode', link], capture_output=True,
                                                 text=True, timeout=15)
                        self.assertEqual(decoded.returncode, 0, decoded.stderr)
                        # ssurl emits JSON5; re-read it through its own parser.
                        decoded_file = root/'decoded.json'
                        decoded_file.write_text(decoded.stdout)
                        encoded = subprocess.run([binary, '--encode', str(decoded_file)],
                                                 capture_output=True, text=True, timeout=15)
                        self.assertEqual(encoded.returncode, 0, encoded.stderr)
                        round_trip = urllib.parse.urlsplit(encoded.stdout.strip())
                        self.assertEqual(round_trip.hostname, expected.hostname)
                        self.assertEqual(round_trip.port, expected.port)
                        self.assertEqual(urllib.parse.unquote(round_trip.username or ''), method)
                        self.assertEqual(urllib.parse.unquote(round_trip.password or ''), key)
                        self.assertEqual(urllib.parse.unquote(round_trip.fragment), '测试 + node')
                        self.assertEqual(json.loads(config.read_text()), original)


if __name__ == '__main__':
    unittest.main(verbosity=2)
