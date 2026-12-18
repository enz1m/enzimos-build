# SPDX-License-Identifier: MIT
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from build_iso import printing_replacements
from contract import Invalid
from system_image import NVIDIA, apply_package_defaults, partition


class SystemImageTest(unittest.TestCase):
    def test_prefers_only_a_matched_cups_pair_from_enzimos(self):
        arch = {name: {'version': '2:2.4.20-2'} for name in ('cups', 'libcups')}
        patched = {name: {'version': '2:2.4.20-2.1'} for name in arch}

        self.assertEqual(printing_replacements(arch, {}), set())
        with patch('build_iso.vercmp', return_value=1) as compare:
            self.assertEqual(printing_replacements(arch, patched), arch.keys())
        compare.assert_called_with('2:2.4.20-2.1', '2:2.4.20-2')
        with self.assertRaisesRegex(ValueError, 'matched'):
            printing_replacements(arch, {'cups': patched['cups']})
        with self.assertRaisesRegex(ValueError, 'matched'):
            printing_replacements(arch, {**arch, 'cups': patched['cups']})
        with patch('build_iso.vercmp', return_value=-1):
            with self.assertRaisesRegex(ValueError, 'verified Arch CUPS version'):
                printing_replacements(arch, patched)

    def test_keeps_package_ownership_and_hardware_sets_disjoint(self):
        names = {'linux', 'linux-lts', 'pacman', 'fcitx5', 'noto-fonts-cjk'}
        records = [{'name': name} for name in names | NVIDIA]
        records.extend({'name': name, 'surface_touch_only': True}
                       for name in ('dkms', 'gcc', 'linux-headers', 'linux-lts-headers'))
        base, extras = partition(records)
        self.assertEqual(base.keys(), names)
        self.assertEqual(extras.keys(), NVIDIA | {'dkms', 'gcc', 'linux-headers', 'linux-lts-headers'})

    def test_refuses_reintroduced_unconditional_firmware_metapackage(self):
        records = [{'name': name} for name in NVIDIA | {
            'linux', 'linux-lts', 'pacman', 'fcitx5', 'noto-fonts-cjk', 'linux-firmware'}]
        with self.assertRaisesRegex(Invalid, 'linux-firmware'):
            partition(records)

    def test_applies_the_masked_hook_hostname_default_to_the_image_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(Invalid):
                apply_package_defaults(root)
            script = root / 'usr/share/libalpm/scripts/enzimos-retain-package-config'
            script.parent.mkdir(parents=True)
            script.write_text("def apply_mdns_default(root):\n"
                              "    (root / 'applied').write_text(str(root))\n"
                              "if __name__ == '__main__':\n"
                              "    raise SystemExit('hook main must not run')\n")
            with self.assertRaises(Invalid):
                apply_package_defaults(root)
            self.assertEqual((root / 'applied').read_text(), str(root))
            script.write_text("def apply_mdns_default(root):\n"
                              "    (root / 'mdns').touch()\n"
                              "def apply_sane_default(root):\n"
                              "    (root / 'sane').touch()\n")
            apply_package_defaults(root)
            self.assertTrue((root / 'mdns').exists() and (root / 'sane').exists())
