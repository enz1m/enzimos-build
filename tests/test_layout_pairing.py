# SPDX-License-Identifier: MIT
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_iso import INSTALLER_RECEIPT, LAYOUT_REVISIONS, PACKAGES_RECEIPT, require_paired_layout

from stage_runtime_layout import git, stage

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

    def test_staged_layout_uses_both_current_payloads_and_passes_production_pairing(self):
        layout = self.directory / 'stage' / Path(LAYOUT_REVISIONS).parent
        layout.mkdir(parents=True)
        (layout / 'source-revisions.json').write_text(json.dumps({
            'enzimos-installer': 'a' * 40, 'enzimos-packages': 'a' * 40,
        }))
        sources = []
        revisions = []
        for name in ('enzimos-installer', 'enzimos-packages'):
            source = self.directory / name
            source.mkdir()
            git(source, 'init', '-q')
            (source / 'payload').write_text(name)
            git(source, 'add', 'payload')
            git(source, '-c', 'user.name=Layout Test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture payload')
            previous = layout / name
            previous.mkdir()
            (previous / 'payload').write_text('previous payload')
            sources.append(source)
            revisions.append(git(source, 'rev-parse', 'HEAD'))

        stage(layout, *sources)
        for source in sources:
            self.assertEqual((layout / source.name / 'payload').read_text(), source.name)
        archive = self.directory / 'rebuilt.pkg.tar.zst'
        subprocess.run(['bsdtar', '-cf', archive, '--zstd', '-C', self.directory / 'stage', 'usr'], check=True)
        installer = package(self.directory, 'rebuilt-installer', INSTALLER_RECEIPT,
                            {'source_heads': {'enzimos-installer': {'local': revisions[0], 'clean': True}}})
        packages = package(self.directory, 'rebuilt-packages', PACKAGES_RECEIPT,
                           {'revision': revisions[1]})
        require_paired_layout(installer, archive, packages)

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

    def test_refuses_runtime_without_build_receipt(self):
        layout = package(self.directory, 'layout', LAYOUT_REVISIONS,
                         {'enzimos-installer': 'b' * 40, 'enzimos-packages': 'c' * 40})
        runtime = package(self.directory, 'rolling-runtime', 'usr/placeholder', {})
        with self.assertRaisesRegex(SystemExit, 'rebuild the Rust runtime and its paired layout'):
            require_paired_layout(self.installer, layout, runtime)


if __name__ == '__main__':
    unittest.main()
