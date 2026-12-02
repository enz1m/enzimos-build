# SPDX-License-Identifier: MIT
import os
import runpy
import subprocess
import sys
import tempfile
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


    def test_squashfs_key_tracks_contents_metadata_and_build_provider(self):
        env = runpy.run_path(str(recovery_env.LOCAL_ENV/'build-from-system.py'))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root/'usr').mkdir()
            (root/'usr/lib').write_text('inside')
            config = root/'config'
            config.write_text('config')
            (root/'link').symlink_to('config')
            providers = [('/usr/bin/mksquashfs', 'a'*64)]
            def key():
                return env['squash_key'](root, ('usr',), providers)

            original = key()
            (root/'usr/lib').write_text('excluded')
            os.utime(config, (1, 1))
            self.assertEqual(key(), original)
            config.write_text('changed')
            self.assertNotEqual(key(), original)
            config.write_text('config')
            initial_mode = config.stat().st_mode & 0o777
            config.chmod(initial_mode ^ 0o100)
            self.assertNotEqual(key(), original)
            config.chmod(initial_mode)
            os.setxattr(config, 'user.recovery-test', b'changed')
            self.assertNotEqual(key(), original)
            os.removexattr(config, 'user.recovery-test')
            providers[0] = ('/usr/bin/mksquashfs', 'b'*64)
            self.assertNotEqual(key(), original)

    def test_squashfs_cache_checks_the_published_bytes(self):
        env = runpy.run_path(str(recovery_env.LOCAL_ENV/'build-from-system.py'))
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)/'root'
            root.mkdir()
            (root/'config').write_text('config')
            output = root.parent/'new.sfs'
            published = root.parent/'published.sfs'
            published.write_bytes(b'known image')
            previous = {'key': env['squash_key'](root, (), []), 'sha256': env['digest'](published)}
            squash = env['cached_squash']
            self.assertEqual(squash(root, output, published, previous, []), previous)
            self.assertFalse(output.exists())
            published.write_bytes(b'bad image')
            self.assertNotEqual(squash(root, output, published, previous, [])['sha256'],
                                previous['sha256'])
            self.assertTrue(output.exists())


if __name__ == '__main__':
    unittest.main()
