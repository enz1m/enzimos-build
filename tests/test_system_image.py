# SPDX-License-Identifier: MIT
import unittest

from contract import Invalid
from system_image import NVIDIA, partition


class SystemImageTest(unittest.TestCase):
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
