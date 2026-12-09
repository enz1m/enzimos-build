# SPDX-License-Identifier: MIT
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from build_install_iso import Invalid, LIVE_HANDOFF_OPTION, LIVE_POWER_DROPINS, media_boot_entries, media_package_filename
from signed_install_media import ENROLLMENT_CERTIFICATE, build_uki, pack_efi_image

MENU = """timeout: 5

/Install enzimOS
    path: boot():/boot/vmlinuz-linux
    module_path: boot():/boot/enzimos-live.img
    cmdline: quiet fbcon=vc:2-62,nodefer

/Install enzimOS (text mode)
    path: boot():/boot/vmlinuz-linux
    module_path: boot():/boot/enzimos-live.img
    cmdline: quiet enzimos.text

/Rescue an existing enzimOS installation
    path: boot():/boot/vmlinuz-linux
    module_path: boot():/boot/enzimos-rescue.img
    cmdline: enzimos.installer-rescue=1 rdinit=/usr/lib/enzimos-native/enzimos-media-rescue-init
"""


class MediaBootProfilesTest(unittest.TestCase):
    def test_plymouth_power_dropins_are_available_to_both_live_stages(self):
        paths = tuple(LIVE_POWER_DROPINS)
        self.assertEqual(len(paths), 3)
        self.assertEqual(tuple(LIVE_POWER_DROPINS), paths)

    def test_media_package_filenames_omit_arch_epochs(self):
        self.assertEqual(
            media_package_filename('lib32-example', 'lib32-example-2:1.2.3-4-x86_64.pkg.tar.zst'),
            'lib32-example-1.2.3-4-x86_64.pkg.tar.zst',
        )
        self.assertEqual(
            media_package_filename('example', 'example-1.2.3-4-any.pkg.tar.zst'),
            'example-1.2.3-4-any.pkg.tar.zst',
        )

    def test_limine_and_uki_use_the_same_boot_modes(self):
        menu, profiles = media_boot_entries(MENU)
        self.assertEqual(menu.count('module_path: boot():/boot/enzimos-live.img'), 3)
        self.assertEqual([name for name, _, _ in profiles], ['install', 'text', 'rescue'])
        for _, _, options in profiles:
            self.assertIn(f'cmdline: {options}\n', menu)
        self.assertIn('enzimos.text', profiles[1][2])
        self.assertIn('rdinit=', profiles[2][2])

    def test_only_the_graphical_profile_scopes_the_live_terminal(self):
        _, profiles = media_boot_entries(MENU)
        self.assertEqual([LIVE_HANDOFF_OPTION in options.split() for _, _, options in profiles],
                         [True, False, False])
        with self.assertRaises(Invalid):
            media_boot_entries(MENU.replace(' fbcon=vc:2-62,nodefer', '', 1))
        with self.assertRaises(Invalid):
            media_boot_entries(MENU.replace('quiet enzimos.text', 'quiet enzimos.text fbcon=vc:2-62,nodefer'))

    def test_signs_one_image_with_shared_kernel_and_initrd(self):
        _, profiles = media_boot_entries(MENU)
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory)
            (out / 'media-ukify-version.stdout').write_text('ukify 262 (262.2-1-arch)\n')
            signed_command = Mock()
            with patch('signed_install_media.run_command') as run:
                build_uki(out, out, out, profiles, signed_command)
            fragments = [call.args[0] for call in run.call_args_list[1:]]
        self.assertEqual(len(fragments), 2)
        for fragment in fragments:
            for option in ('--linux', '--initrd', '--secureboot-private-key'):
                self.assertNotIn(option, fragment)
        self.assertEqual(signed_command.call_count, 2)
        build, verify = [call.args[0] for call in signed_command.call_args_list]
        self.assertEqual(build.count('--linux'), 1)
        self.assertEqual(build.count('--initrd'), 1)
        self.assertEqual(build.count('--join-profile'), 2)
        self.assertEqual(build.count('--secureboot-private-key'), 1)
        self.assertEqual(build[build.index('--output') + 1], verify[-1])
        self.assertTrue(verify[-1].endswith('/EFI/Linux/enzimos.efi'))

    @unittest.skipUnless(all(shutil.which(tool) for tool in ('mformat', 'mcopy', 'mdir')),
                         'mtools required')
    def test_fat_image_contains_the_boot_tree_and_is_sized_to_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            tree = work / 'tree'
            uki = tree / 'EFI/Linux/enzimos.efi'
            uki.parent.mkdir(parents=True)
            uki.write_bytes(b'signed UKI fixture')
            certificate = tree / ENROLLMENT_CERTIFICATE
            certificate.write_bytes(b'certificate fixture')
            image = work / 'boot.img'
            pack_efi_image(tree, image)
            self.assertEqual(image.stat().st_size, 64 * 1024**2)
            listing = subprocess.check_output(['mdir', '-b', '-i', str(image), '::/'],
                                              text=True).splitlines()
            self.assertEqual(listing[0], f'::/{ENROLLMENT_CERTIFICATE}')
            self.assertEqual(
                subprocess.check_output(['mcopy', '-i', str(image), '::/EFI/Linux/enzimos.efi', '-']),
                uki.read_bytes(),
            )
