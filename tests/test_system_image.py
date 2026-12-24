# SPDX-License-Identifier: MIT
import tempfile
import unittest
from pathlib import Path

from contract import Invalid
from system_image import NVIDIA, apply_package_defaults, partition, require_certificates


class SystemImageTest(unittest.TestCase):

    def test_keeps_package_ownership_and_hardware_sets_disjoint(self):
        names = {'linux', 'linux-lts', 'pacman', 'fcitx5', 'noto-fonts-cjk'}
        records = [{'name': name} for name in names | NVIDIA]
        records.extend({'name': name, 'surface_touch_only': True}
                       for name in ('dkms', 'gcc', 'linux-headers', 'linux-lts-headers'))
        base, extras = partition(records)
        self.assertEqual(base.keys(), names)
        self.assertEqual(extras.keys(), NVIDIA | {'dkms', 'gcc', 'linux-headers', 'linux-lts-headers'})

    def test_refuses_an_image_without_trusted_certificates(self):
        with tempfile.TemporaryDirectory() as temporary:
            bundle = Path(temporary, 'etc/ca-certificates/extracted/tls-ca-bundle.pem')
            bundle.parent.mkdir(parents=True)
            bundle.touch()
            with self.assertRaises(Invalid):
                require_certificates(Path(temporary))
            bundle.write_text('-----BEGIN CERTIFICATE-----')
            require_certificates(Path(temporary))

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
