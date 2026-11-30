# SPDX-License-Identifier: MIT
import unittest
from unittest.mock import patch

from build_iso import printing_replacements
from contract import Invalid
from system_image import NVIDIA, partition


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
