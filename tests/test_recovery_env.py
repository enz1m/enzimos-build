# SPDX-License-Identifier: MIT
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import recovery_env  # noqa: E402


class RecoveryEnvironmentSources(unittest.TestCase):
    def test_builder_scripts_replace_recovery_ui_copies(self):
        for name in ('recovery-env-publish-archive', 'recovery-env-root.sh'):
            self.assertEqual(recovery_env.env_source(name), recovery_env.LOCAL_ENV/name)
        self.assertEqual(recovery_env.env_source('greetd.toml'), recovery_env.LOCAL_ENV/'greetd.toml')

    def test_terminal_starts_with_ram_environment_guidance(self):
        path = recovery_env.env_source('terminalrc')
        destination, mode = recovery_env.ENV_FILES['terminalrc']
        self.assertNotIn(destination, recovery_env.STAGED)
        self.assertEqual(mode, 0o644)
        shell = subprocess.run(
            ['bash', '--noprofile', '--norc', str(path)],
            env={**os.environ, 'PATH': '/usr/bin'},
            capture_output=True, text=True, check=True,
        )
        self.assertEqual(shell.stderr, '')
        self.assertIn('This recovery environment runs from memory.', shell.stdout)
        self.assertIn('Command-line recovery', shell.stdout)

    def test_owner_signed_installs_hand_publication_to_the_policy(self):
        script = (recovery_env.LOCAL_ENV/'recovery-env-publish-archive').read_text()
        self.assertLess(script.index('exec /usr/lib/enzimos-native/enzimos-policy secure-boot recovery-entries'),
                        script.index('enzimos-recovery-env.conf.new'))

    def test_initramfs_hashes_the_devices_it_mounts(self):
        script = (recovery_env.LOCAL_ENV/'recovery-env-root.sh').read_text()
        for marker in ('enzimos\\.recovery_env\\.base_sha256', 'enzimos\\.recovery_env\\.usr_sha256',
                       'sha256sum "$device"', 'mount -t squashfs -o ro "$device"'):
            self.assertIn(marker, script)
        self.assertNotIn('ro,loop', script)


if __name__ == '__main__':
    unittest.main()
