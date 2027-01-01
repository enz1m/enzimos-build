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

    def test_recovery_leaves_out_32_bit_packages_and_serif_cjk_faces(self):
        env = runpy.run_path(str(recovery_env.LOCAL_ENV/'build-from-system.py'))
        with tempfile.TemporaryDirectory() as work:
            database = Path(work)
            def package(name, **relations):
                (database/f'{name}-1').mkdir()
                (database/f'{name}-1/desc').write_text(f'%NAME%\n{name}\n' + ''.join(
                    f'\n%{field.upper()}%\n{value}\n' for field, value in relations.items()))

            for name in env['ROOTS']:
                package(name, depends='libcrypto.so=3-64')
            package('lib32-openssl', provides='libcrypto.so=3-32')
            package('openssl', provides='libcrypto.so=3-64')
            chosen = {entry.name for entry in env['recovery_packages'](database)}
            self.assertIn('openssl-1', chosen)
            self.assertNotIn('lib32-openssl-1', chosen)
        fonts = Path('usr/share/fonts/noto-cjk')
        self.assertTrue(env['selected'](fonts/'NotoSansCJK-Regular.ttc', False))
        self.assertFalse(env['selected'](fonts/'NotoSerifCJK-Regular.ttc', False))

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


class RecoveryPublication(unittest.TestCase):
    images = ('vmlinuz', 'initrd.img', 'base.sfs', 'usr.sfs')

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root/'bin'
        self.bin.mkdir()
        self.esp = self.root/'esp'
        self.entries = self.esp/'loader/entries'
        self.entries.mkdir(parents=True)
        self.entry = self.entries/'enzimos-recovery-env.conf'
        self.previous = self.entries/'enzimos-recovery-env-previous.conf'
        self.uki = '/enzimos/secure-boot/' + '7' * 64 + '.efi'
        self.legacy = self.esp/'enzimos/recovery-env'
        self.legacy.mkdir(parents=True)
        for name in self.images:
            (self.legacy/name).write_text(f'old {name}')
        self.old = 'linux /enzimos/recovery-env/vmlinuz\n'
        self.entry.write_text(self.old)
        self.menu = self.esp/'limine/limine.conf'
        self.available = self.root/'available'
        self.available.write_text('1000\n')
        self.retired = self.root/'retired'

        def command(name, body):
            path = self.bin/name
            path.write_text(f'#!/usr/bin/bash\nset -eu\n{body}\n')
            path.chmod(0o755)
            return path

        command('df', f'cat {self.available}')
        command('pacman', "echo 'test package inventory'")
        self.inputs = self.root/'inputs'
        self.inputs.write_text('{"kernel": "original"}\n')
        self.events = self.root/'events'
        data = self.root/'data'
        data.mkdir()
        builder = recovery_env.LOCAL_ENV/'build-from-system.py'
        command('systemd-notify', f'echo ready >> {self.events}')
        (data/'build-from-system.py').write_text(f"""#!/usr/bin/bash
if [[ $1 == --inputs ]]; then
    cat {self.inputs}
else
    exec {sys.executable} {builder} "$@"
fi
""")
        (data/'build-from-system.py').chmod(0o755)
        command('unshare', f"""
            echo build >> {self.events}
            out=${{@: -3:1}}
            published=${{@: -2:1}}
            for name in {' '.join(self.images[:2])}; do
                printf 'new %s' "$name" > "$out/$name"
            done
            # Like the builder, reuse published images and build the missing ones.
            for name in {' '.join(self.images[2:])}; do
                [[ -s $published/$name ]] || printf 'new %s' "$name" > "$out/$name"
            done
            printf '{{}}' > "$out/artifacts.json"
        """)
        command('cp', f"""
            /usr/bin/cp "$@"
            if [[ -e {self.root/'cut'} ]]; then
                kill -KILL "$PPID"
            fi
        """)
        # The live gate fails when no restore point can make room.
        gate = command('live-gate', 'exit 1')
        policy = command('policy', f"""
            if [[ $1 == boot-retire && $2 == auto ]]; then
                printf 'retired\n' >> {self.retired}
                if [[ -e {self.root/'reclaim'} ]]; then
                    printf '4194304\n' > {self.available}
                fi
                exit 0
            fi
            entry={self.entry}
            printf '%s\n' "$*" >> {self.root/'calls'}
            if [[ $# == 2 && -e {self.root/'secure'} ]]; then
                exit 0
            fi
            [[ $1 == secure-boot && $2 == recovery-entries && $3 == --slot ]]
            src={self.legacy}
            if [[ $4 != legacy ]]; then src=$src-$4; fi
            for name in {' '.join(self.images)}; do
                [[ -s $src/$name ]]
            done
            printf 'linux /enzimos/%s/vmlinuz\n' "${{src##*/}}" > "$entry"
            if [[ -e {self.root/'secure'} ]]; then
                printf 'uki {self.uki}\n' >> "$entry"
            fi
            # The policy retires the backup entry after every main entry publication.
            rm -f {self.previous}
            if [[ -e {self.menu} && ! -e {self.root/'trial'} ]]; then
                printf '/enzimOS Recovery\n    path: boot():/enzimos/%s/vmlinuz\n' "${{src##*/}}" > {self.menu}
            fi
        """)
        self.script = self.root/'publish'
        source = (recovery_env.LOCAL_ENV/'recovery-env-publish').read_text()
        self.script.write_text(source.replace('PATH=/usr/bin', f'PATH={self.bin}:/usr/bin', 1)
                               .replace('esp=/boot', f'esp={self.esp}')
                               .replace('data=/usr/lib/enzimos/recovery-env', f'data={data}')
                               .replace('/usr/lib/enzimos-native/enzimos-live-gate', str(gate))
                               .replace('state=/var/lib/enzimos/recovery-env', f'state={self.root}/state')
                               .replace('secure=/var/lib/enzimos-control/secure-boot/config.json',
                                        f'secure={self.root}/secure')
                               .replace('db_lock=/var/lib/pacman/db.lck', f'db_lock={self.root}/db.lck')
                               .replace('policy=/usr/lib/enzimos-native/enzimos-policy',
                                        f'policy={policy}'))

    def publish(self):
        return subprocess.run(['bash', str(self.script)], text=True, capture_output=True, timeout=10,
                              env={**os.environ, 'NOTIFY_SOCKET': 'fixture'})

    def test_same_inputs_skip_build_but_modified_kernel_or_artifact_rebuilds(self):
        self.available.write_text('4194304\n')
        self.assertEqual(self.publish().returncode, 0)
        self.assertIn('input manifest hit', self.publish().stdout)
        self.assertEqual(self.events.read_text().split(), ['ready', 'build', 'ready'])

        self.inputs.write_text('{"kernel": "updated"}\n')
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.events.read_text().split()[-2:], ['ready', 'build'])

        (self.legacy.with_name('recovery-env-a')/'vmlinuz').write_text('corrupt')
        self.assertEqual(self.publish().returncode, 0)
        self.assertEqual(self.events.read_text().split()[-2:], ['ready', 'build'])

    def test_retained_kernel_view_defers_recovery_publication(self):
        executable = self.bin/'mountpoint'
        executable.write_text('#!/bin/bash\n[[ $* == "-q /usr/lib/modules" ]]\n')
        executable.chmod(0o755)
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('will resume after reboot', result.stdout)
        self.assertEqual(self.events.read_text().split(), ['ready'])
        self.assertEqual(self.entry.read_text(), self.old)

    def test_package_lock_taken_during_the_build_defers_and_cleans_destination(self):
        self.available.write_text('4194304\n')
        lock = self.root/'db.lck'
        cp = self.bin/'cp'
        cp.write_text(cp.read_text() + f'touch {lock}\n')
        result = self.publish()
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertFalse(self.legacy.with_name('recovery-env-a').exists())
        self.assertEqual(self.entry.read_text(), self.old)

    def test_busy_policy_defers_before_the_build(self):
        self.available.write_text('4194304\n')
        policy = self.bin/'policy'
        policy.write_text('#!/usr/bin/bash\nexit 75\n')
        result = self.publish()
        self.assertEqual(result.returncode, 75, result.stderr)
        self.assertNotIn('build', self.events.read_text().split())
        self.assertEqual(self.entry.read_text(), self.old)

    def test_shortage_retries_after_guarded_retirement(self):
        (self.root/'reclaim').touch()
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.retired.read_text(), 'retired\n')
        self.assertIn('recovery-env-a/vmlinuz', self.entry.read_text())
        self.assertEqual((self.legacy.with_name('recovery-env-a')/'usr.sfs').read_text(), 'old usr.sfs')
        self.assertFalse(self.legacy.exists())

    def test_shortage_preserves_the_old_recovery(self):
        result = self.publish()
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn('not enough space on the boot partition', result.stderr)
        self.assertEqual(self.entry.read_text(), self.old)
        self.assertFalse(self.legacy.with_name('recovery-env-a').exists())

    def test_interrupted_copy_leaves_old_images_and_retries(self):
        self.available.write_text('4194304\n')
        cut = self.root/'cut'
        cut.touch()
        result = self.publish()
        self.assertEqual(result.returncode, -9, result.stderr)
        self.assertEqual(self.entry.read_text(), self.old)
        self.assertEqual([(self.legacy/name).read_text() for name in self.images],
                         [f'old {name}' for name in self.images])
        cut.unlink()
        retry = self.publish()
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertIn('recovery-env-a/vmlinuz', self.entry.read_text())


    def slot(self, name, prefix):
        directory = self.legacy.with_name(f'recovery-env-{name}')
        directory.mkdir()
        for image in self.images:
            (directory/image).write_text(f'{prefix} {image}')
        return directory

    def policy_calls(self):
        return (self.root/'calls').read_text().splitlines()

    def test_cut_after_backup_written_reconciles_before_publishing(self):
        self.available.write_text('4194304\n')
        self.previous.write_text(self.old)
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self.policy_calls()[0], 'secure-boot recovery-entries --slot legacy')
        self.assertIn('recovery-env-a/vmlinuz', self.entry.read_text())

    def test_cut_after_main_switch_keeps_the_new_slot(self):
        self.available.write_text('4194304\n')
        self.slot('a', 'switched')
        self.previous.write_text(self.old)
        self.entry.write_text('linux /enzimos/recovery-env-a/vmlinuz\n')
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self.policy_calls()[0], 'secure-boot recovery-entries --slot a')
        self.assertNotIn('--slot legacy', '\n'.join(self.policy_calls()))
        self.assertFalse(self.legacy.exists())

    def test_menu_held_by_a_restore_trial_is_updated_after_it(self):
        self.available.write_text('4194304\n')
        old = self.slot('b', 'old')
        self.entry.write_text('linux /enzimos/recovery-env-b/vmlinuz\n')
        self.menu.parent.mkdir()
        self.menu.write_text('/enzimOS Recovery\n    path: boot():/enzimos/recovery-env-b/vmlinuz\n')
        trial = self.root/'trial'
        trial.touch()
        for _ in range(2):
            result = self.publish()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('recovery-env-a/vmlinuz', self.entry.read_text())
            self.assertIn('recovery-env-b/vmlinuz', self.menu.read_text())
            self.assertTrue((old/'vmlinuz').exists())
        trial.unlink()
        self.inputs.write_text('{"kernel": "updated"}\n')
        (self.legacy.with_name('recovery-env-a')/'vmlinuz').write_text('outdated')
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('recovery-env-b/vmlinuz', self.entry.read_text())
        self.assertIn('recovery-env-b/vmlinuz', self.menu.read_text())
        self.assertFalse(self.legacy.with_name('recovery-env-a').exists())

    def test_backup_without_a_usable_slot_rebuilds(self):
        self.available.write_text('4194304\n')
        self.previous.write_text('linux /enzimos/recovery-env-b/vmlinuz\n')
        self.entry.write_text('')
        for image in self.images:
            (self.legacy/image).unlink()
        self.legacy.rmdir()
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.previous.exists())
        self.assertIn('recovery-env-a/vmlinuz', self.entry.read_text())

    def test_cut_during_slot_retirement_finishes_it(self):
        self.available.write_text('4194304\n')
        self.slot('a', 'current')
        self.entry.write_text('linux /enzimos/recovery-env-a/vmlinuz\n')
        for image in self.images[:3]:
            (self.legacy/image).unlink()
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.legacy.exists())

    def test_cut_before_receipt_rebuilds_and_removes_stale_work(self):
        self.available.write_text('4194304\n')
        self.assertEqual(self.publish().returncode, 0)
        receipt = self.root/'state/publication.json'
        receipt.unlink()
        stale = self.root/'state/build.cutbefore/root/usr'
        stale.mkdir(parents=True)
        (stale/'member').write_text('copied before the cut')
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.events.read_text().split()[-2:], ['ready', 'build'])
        self.assertTrue(receipt.exists())
        self.assertFalse(stale.parent.parent.exists())
        self.assertIn('input manifest hit', self.publish().stdout)

    def owner_signed(self):
        self.available.write_text('67108864\n')
        (self.root/'secure').write_text('{}\n')
        signed = self.esp/self.uki.lstrip('/')
        signed.parent.mkdir(parents=True)
        signed.write_text('signed recovery')
        return f'uki {self.uki}\n'

    def test_owner_signed_cut_after_main_switch_keeps_the_new_slot(self):
        uki = self.owner_signed()
        self.slot('a', 'switched')
        self.previous.write_text(self.old + uki)
        self.entry.write_text('linux /enzimos/recovery-env-a/vmlinuz\n' + uki)
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.previous.exists())
        self.assertEqual(self.policy_calls()[0], 'secure-boot recovery-entries --slot a')
        self.assertNotIn('--slot legacy', '\n'.join(self.policy_calls()))


class RecoveryPrepareUnlock(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bin = self.root/'bin'
        self.bin.mkdir()
        self.state = self.root/'state'
        self.state.mkdir()
        self.installed = self.root/'installed'
        self.etc = self.root/'etc'
        self.etc.mkdir()
        (self.etc/'passwd').write_text('root:x:0:0:root:/root:/usr/bin/bash\n')
        (self.etc/'shadow').write_text('root:!*:1::::::\n')
        (self.etc/'group').write_text('root:x:0:\nwheel:x:998:\n')
        self.recovery_key = False
        self.expected_secret = 'correct-secret'

        def command(name, body):
            path = self.bin/name
            path.write_text(f'#!/usr/bin/bash\nset -eu\n{body}\n')
            path.chmod(0o755)
            return path

        command('findmnt', 'echo /dev/vda1')
        command('lsblk', 'if [[ $1 == -ndo ]]; then echo vda; else echo "/dev/vda2 enzimos-root"; fi')
        command('blkid', 'echo crypto_LUKS')
        command('systemctl', 'exit 0')
        self.systemd_cryptsetup = command('systemd-cryptsetup', 'exit 1')
        self.token_flag = self.root/'has-token'
        command('cryptsetup', f"""
            if [[ $1 == luksDump ]]; then
                if [[ -e {self.token_flag} ]]; then
                    echo '  0: systemd-recovery'
                fi
                exit 0
            fi
            if [[ $1 == open ]]; then
                secret=$(cat)
                if [[ $secret == "{self.expected_secret}" ]]; then
                    exit 0
                fi
                exit 1
            fi
            exit 1
        """)
        self.gate = command('enzimos-live-gate', 'echo enzimos-root')
        installed_etc = self.installed/'root/etc'
        installed_etc.mkdir(parents=True)
        (installed_etc/'group').write_text('wheel:x:998:alice\n')
        (installed_etc/'passwd').write_text('alice:x:1000:1000:Alice:/home/alice:/usr/bin/bash\n')
        (installed_etc/'shadow').write_text('alice:$6$hash:1::::::\n')
        command('mount', 'exit 0')

        source = (recovery_env.LOCAL_ENV/'recovery-env-prepare').read_text()
        self.script = self.root/'recovery-env-prepare'
        self.script.write_text(
            source.replace('PATH=/usr/bin', f'PATH={self.bin}:/usr/bin', 1)
                  .replace('state=/run/enzimos-recovery-env', f'state={self.state}', 1)
                  .replace('installed=/run/enzimos-installed', f'installed={self.installed}', 1)
                  .replace('/dev/mapper/enzimos-crypt', f'{self.root}/enzimos-crypt')
                  .replace('/usr/lib/systemd/systemd-cryptsetup', str(self.systemd_cryptsetup))
                  .replace('/usr/lib/enzimos-native/enzimos-live-gate', str(self.gate))
                  .replace('top=/run/enzimos/recovery-top', f'top={self.root}/top')
                  .replace('/run/enzimos ', f'{self.root}/run-enzimos ')
                  .replace('/var/lib/enzimos-control', f'{self.root}/control')
                  .replace(' /boot', f' {self.root}/boot')
                  .replace(' /home', f' {self.root}/home')
                  .replace(' /etc/', f' {self.etc}/')
                  .replace('>> /etc/', f'>> {self.etc}/')
                  .replace('"/etc/', f'"{self.etc}/')
                  .replace(' /etc/group', f' {self.etc}/group')
        )

    def run_prepare(self, *args, stdin=''):
        return subprocess.run(
            ['bash', str(self.script), *args],
            input=stdin,
            text=True,
            capture_output=True,
            timeout=10,
        )

    def test_failed_boot_unlock_records_locked_state_and_recovery_key_presence(self):
        result = self.run_prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('stays locked', result.stdout)
        self.assertEqual((self.state/'locked').read_text(), 'recovery_key=0\n')
        self.assertFalse((self.state/'attached').exists())

        self.token_flag.touch()
        result = self.run_prepare()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.state/'locked').read_text(), 'recovery_key=1\n')

    def test_unlock_stdin_retries_and_imports_administrators_when_valid(self):
        self.token_flag.touch()
        self.assertEqual(self.run_prepare().returncode, 0)
        bad = self.run_prepare('--unlock-stdin', stdin='wrong-secret')
        self.assertEqual(bad.returncode, 1)
        self.assertTrue((self.state/'locked').exists())
        self.assertFalse((self.state/'attached').exists())

        good = self.run_prepare('--unlock-stdin', stdin=self.expected_secret)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertFalse((self.state/'locked').exists())
        self.assertTrue((self.state/'attached').exists())
        self.assertIn('alice:x:1000:1000:Alice:/home/alice:/bin/sh', (self.etc/'passwd').read_text())
        self.assertIn('wheel:x:998:alice', (self.etc/'group').read_text())

    def test_pending_update_can_find_the_original_root_before_importing_accounts(self):
        log = self.root/'mounts'
        (self.bin/'mount').write_text(f'#!/usr/bin/bash\necho "$@" >> {log}\n')
        unmount = self.bin/'umount'
        unmount.write_text(f'#!/usr/bin/bash\necho "$1" >> {self.root}/detached\n')
        unmount.chmod(0o755)
        self.gate.write_text('#!/usr/bin/bash\nexit 1\n')
        self.assertEqual(self.run_prepare('--unlock-stdin', stdin=self.expected_secret).returncode, 1)
        self.assertEqual((self.root/'detached').read_text().splitlines(),
                         [str(self.root/name) for name in ('control', 'top', 'boot')])
        log.unlink()
        self.gate.write_text(f"""#!/usr/bin/bash
            set -eu
            grep -q 'ro,rescue=nologreplay,.*subvolid=5 ' {log}
            grep -q 'ro,rescue=nologreplay,.*subvol=enzimos-control ' {log}
            echo restored-original
        """)
        result = self.run_prepare('--unlock-stdin', stdin=self.expected_secret)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(log.read_text(), r'ro,rescue=nologreplay,.*subvol=restored-original ')
        self.assertIn('wheel:x:998:alice', (self.etc/'group').read_text())

    def test_unlock_stdin_backs_off_after_repeated_failures(self):
        slept = self.root/'slept'
        (self.bin/'sleep').write_text(f'#!/usr/bin/bash\necho "$1" >> {slept}\n')
        (self.bin/'sleep').chmod(0o755)
        self.assertEqual(self.run_prepare().returncode, 0)
        for _ in range(4):
            self.assertEqual(self.run_prepare('--unlock-stdin', stdin='wrong-secret').returncode, 1)
        self.assertEqual(slept.read_text().split(), ['4'])
        self.assertEqual((self.state/'unlock-failures').read_text(), '4\n')

        good = self.run_prepare('--unlock-stdin', stdin=self.expected_secret)
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertEqual(slept.read_text().split(), ['4', '8'])
        self.assertFalse((self.state/'unlock-failures').exists())

if __name__ == '__main__':
    unittest.main()
