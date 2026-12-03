# SPDX-License-Identifier: MIT
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_iso import INSTALLER_RECEIPT, LAYOUT_REVISIONS, PACKAGES_RECEIPT, require_paired_layout


def package(directory, name, member, body):
    root = directory / name
    (root / member).parent.mkdir(parents=True)
    (root / member).write_text(json.dumps(body))
    archive = directory / f'{name}.pkg.tar.zst'
    subprocess.run(['bsdtar', '-cf', archive, '--zstd', '-C', root, member.split('/')[0]], check=True)
    return archive


class LayoutPairingTest(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.installer = package(self.directory, 'installer', INSTALLER_RECEIPT,
                                 {'source_heads': {'enzimos-installer': {'local': 'b' * 40, 'clean': True}}})
        self.packages = package(self.directory, 'packages', PACKAGES_RECEIPT, {'revision': 'c' * 40})

    def test_accepts_layout_cut_from_the_installer_revision(self):
        layout = package(self.directory, 'layout', LAYOUT_REVISIONS,
                         {'enzimos-installer': 'b' * 40, 'enzimos-packages': 'c' * 40})
        require_paired_layout(self.installer, layout, self.packages)

    def test_refuses_layout_left_on_an_earlier_installer_revision(self):
        layout = package(self.directory, 'layout', LAYOUT_REVISIONS,
                         {'enzimos-installer': 'a' * 40, 'enzimos-packages': 'c' * 40})
        with self.assertRaisesRegex(SystemExit, 'rebuild the runtime layout'):
            require_paired_layout(self.installer, layout, self.packages)

    def test_refuses_layout_left_on_an_earlier_packages_revision(self):
        layout = package(self.directory, 'layout', LAYOUT_REVISIONS,
                         {'enzimos-installer': 'b' * 40, 'enzimos-packages': 'a' * 40})
        with self.assertRaisesRegex(SystemExit, 'records packages'):
            require_paired_layout(self.installer, layout, self.packages)


if __name__ == '__main__':
    unittest.main()
