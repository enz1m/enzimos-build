# SPDX-License-Identifier: MIT
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from build_iso import INSTALLER_RECEIPT, LAYOUT_REVISIONS, PACKAGES_RECEIPT, require_paired_layout

from stage_runtime_layout import git, stage, verify, REQUIRED

def fixture_inputs(name):
    if name == 'enzimos-installer':
        return REQUIRED + tuple('packaging/rust/live/ui-' + part for part in ('install', 'network', 'partition'))
    return REQUIRED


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
            for rel in fixture_inputs(name):
                (source/rel).parent.mkdir(parents=True, exist_ok=True)
                (source/rel).write_text(name + rel)
            git(source, 'add', 'packaging')
            (source / 'payload').write_text(name)
            git(source, 'add', 'payload')
            git(source, '-c', 'user.name=Layout Test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture payload')
            previous = layout / name
            previous.mkdir()
            (previous/'packaging/rust').mkdir(parents=True)
            (previous/REQUIRED[0]).write_text('old')
            (previous/REQUIRED[1]).hardlink_to(previous/REQUIRED[0])
            sources.append(source)
            revisions.append(git(source, 'rev-parse', 'HEAD'))

        stage(layout, *sources)
        for source in sources:
            for rel in REQUIRED:
                self.assertEqual((layout/source.name/rel).read_text(), source.name + rel)
        archive = self.directory / 'rebuilt.pkg.tar.zst'
        subprocess.run(['bsdtar', '-cf', archive, '--zstd', '-C', self.directory / 'stage', 'usr'], check=True)
        installer = package(self.directory, 'rebuilt-installer', INSTALLER_RECEIPT,
                            {'source_heads': {'enzimos-installer': {'local': revisions[0], 'clean': True}}})
        packages = package(self.directory, 'rebuilt-packages', PACKAGES_RECEIPT,
                           {'revision': revisions[1]})
        require_paired_layout(installer, archive, packages)

    def test_staged_layout_adds_new_live_installer_files_only(self):
        layout = self.directory / 'stage' / Path(LAYOUT_REVISIONS).parent
        layout.mkdir(parents=True)
        (layout / 'source-revisions.json').write_text(json.dumps({}))
        sources = {}
        for name in ('enzimos-installer', 'enzimos-packages'):
            source = self.directory / name
            (source / 'live').mkdir(parents=True)
            git(source, 'init', '-q')
            for rel in fixture_inputs(name):
                (source/rel).parent.mkdir(parents=True, exist_ok=True)
                (source/rel).write_text(name + rel)
            git(source, 'add', 'packaging')
            for relative, body in (('live/known.sh', 'current'), ('live/added.sh', 'new'), ('other/extra', 'x')):
                (source / relative).parent.mkdir(exist_ok=True)
                (source / relative).write_text(body)
            (source / 'live/added.sh').chmod(0o775)
            (source / 'live/known.sh').chmod(0o664)
            git(source, 'add', '.')
            git(source, '-c', 'user.name=Layout Test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture payload')
            (layout / name / 'live').mkdir(parents=True)
            (layout / name / 'live/known.sh').write_text('previous')
            sources[name] = source
        stage(layout, sources['enzimos-installer'], sources['enzimos-packages'])
        installer, packages = layout / 'enzimos-installer', layout / 'enzimos-packages'
        self.assertEqual((installer / 'live/known.sh').read_text(), 'current')
        self.assertEqual((installer / 'live/added.sh').read_text(), 'new')
        self.assertEqual((installer / 'live/added.sh').stat().st_mode & 0o777, 0o755)
        self.assertEqual((installer / 'live/known.sh').stat().st_mode & 0o777, 0o644)
        self.assertFalse((installer / 'other/extra').exists())
        self.assertFalse((packages/'live/known.sh').exists())
        (installer/'live/known.sh').chmod(0o600)
        with self.assertRaisesRegex(ValueError, 'Git payload'):
            verify(layout)
        self.assertFalse((packages / 'live/added.sh').exists())
        wrapper = installer / 'packaging/rust/live/ui-partition'
        wrapper.unlink()
        with self.assertRaisesRegex(ValueError, 'missing layout input'):
            verify(layout)

    def test_staged_layout_follows_renamed_runtime_files(self):
        layout = self.directory / 'stage' / Path(LAYOUT_REVISIONS).parent
        layout.mkdir(parents=True)
        (layout / 'source-revisions.json').write_text(json.dumps({}))
        sources = {}
        for name in ('enzimos-installer', 'enzimos-packages'):
            source = self.directory / name
            (source / 'live').mkdir(parents=True)
            git(source, 'init', '-q')
            for rel in fixture_inputs(name):
                (source/rel).parent.mkdir(parents=True, exist_ok=True)
                (source/rel).write_text(name + rel)
            git(source, 'add', 'packaging')
            (source / 'live/known.sh').write_text('current')
            if name == 'enzimos-packages':
                (source / 'packaging/rust/root').mkdir(parents=True)
                (source / 'packaging/rust/root/renamed.conf').write_text('current')
            git(source, 'add', '.')
            git(source, '-c', 'user.name=Layout Test', '-c', 'user.email=test@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture payload')
            (layout / name / 'live').mkdir(parents=True)
            (layout / name / 'live/known.sh').write_text('previous')
            sources[name] = source
        previous = layout / 'enzimos-packages/packaging/rust/root'
        previous.mkdir(parents=True)
        (previous / 'earlier.conf').write_text('previous')
        stage(layout, sources['enzimos-installer'], sources['enzimos-packages'])
        self.assertEqual(sorted(p.name for p in previous.iterdir()), ['renamed.conf'])
        self.assertEqual((previous / 'renamed.conf').read_text(), 'current')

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
