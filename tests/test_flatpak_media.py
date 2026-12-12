# SPDX-License-Identifier: MIT
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_install_iso
import prepare_flatpak_media
from contract import Invalid


FLATHUB_APP = 'org.example.Viewer'
BROWSER = 'org.enzim.Browser'


def source(root, name, remote, apps, status=None):
    directory = root / name
    repo = directory / 'usb/.ostree/repo'
    repo.mkdir(parents=True)
    (repo / 'config').write_text('[core]\n')
    (directory / remote).write_text('[Flatpak Repo]\n')
    (directory / 'apps.txt').write_text(''.join(app + '\n' for app in apps))
    if status:
        (directory / 'build.json').write_text(json.dumps({'status': status}))
    return directory


class FlatpakMediaTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_export_uses_private_installation_and_explicit_refs(self):
        root = self.root
        descriptor = root / 'descriptor'
        descriptor.write_bytes(b'example')
        overrides = {'FLATPAK_USER_DIR': str(root), 'FLATPAK_GL_DRIVERS': 'custom',
                     'LC_MESSAGES': 'fr_FR', 'LANGUAGE': 'fr', 'OSTREE_REPO': str(root)}
        with (patch.dict(os.environ, overrides),
              patch.object(prepare_flatpak_media, 'urlopen') as remote,
              patch.object(prepare_flatpak_media, 'ENZIMOS_DESCRIPTOR_SHA256',
                           hashlib.sha256(descriptor.read_bytes()).hexdigest()),
              patch.object(prepare_flatpak_media, 'run', return_value='a' * 64) as flatpak,
              patch.object(prepare_flatpak_media.subprocess, 'run'),
              patch.object(prepare_flatpak_media, 'verify_offline_refs') as verify):
            remote.return_value.__enter__.return_value.read.return_value = descriptor.read_bytes()
            prepare_flatpak_media.prepare(root / 'out', descriptor, [])
        self.assertEqual(verify.call_count, 2)
        installs = []
        for call in flatpak.call_args_list:
            env, command, *args = call.args
            self.assertNotEqual(env['FLATPAK_USER_DIR'], str(root))
            self.assertEqual(env['FLATPAK_GL_DRIVERS'], 'default')
            self.assertEqual(env['LC_ALL'], 'C.UTF-8')
            self.assertNotIn('OSTREE_REPO', env)
            if command == 'install':
                self.assertIn('--no-related', args)
                installs.extend(args)
        self.assertIn('runtime/org.freedesktop.Platform.VAAPI.Intel/x86_64/26.08', installs)
        self.assertIn('runtime/org.gnome.Platform.Locale/x86_64/51', installs)
        self.assertIn('app/org.enzim.Browser/x86_64/stable', installs)
    def test_each_remote_gets_its_own_directory_and_declaration(self):
        flathub = source(self.root, 'fh', 'flathub.flatpakrepo', [FLATHUB_APP])
        ours = source(self.root, 'ez', 'enzimos.flatpakrepo', [BROWSER],
                      'PASS-enzimos-flatpaks-prepared')
        media = self.root / 'media'
        media.mkdir()
        declared = build_install_iso.stage_flatpaks(media, flathub, ours)
        self.assertEqual(declared, ([FLATHUB_APP], {'enzimos_flatpaks': [BROWSER]}))
        for name in ('flatpak/repo/config', 'flatpak/flathub.flatpakrepo',
                     'flatpak-enzimos/repo/config', 'flatpak-enzimos/enzimos.flatpakrepo',
                     'flatpak-enzimos/apps.txt'):
            self.assertTrue((media / name).is_file(), name)
        self.assertEqual(build_install_iso.stage_flatpaks(self.root / 'empty'), ([], {}))

        repo = media / 'flatpak-enzimos/repo'
        alias = repo / 'refs/browser'
        alias.parent.mkdir()
        alias.symlink_to('../config')
        build_install_iso.write_media_checksums(media)
        expected = hashlib.sha256((repo / 'config').read_bytes()).hexdigest()
        checksums = (media / 'SHA256SUMS').read_text().splitlines()
        self.assertIn(f'{expected}  flatpak-enzimos/repo/refs/browser', checksums)

        alias.unlink()
        alias.symlink_to('../../apps.txt')
        with self.assertRaises(Invalid):
            build_install_iso.write_media_checksums(media)

    def test_enzimos_source_needs_flathub_a_passed_export_and_distinct_apps(self):
        flathub = source(self.root, 'fh', 'flathub.flatpakrepo', [FLATHUB_APP])
        for name, apps, status, base in (
            ('alone', [BROWSER], 'PASS-enzimos-flatpaks-prepared', None),
            ('failed', [BROWSER], 'FAIL', flathub),
            ('overlap', [FLATHUB_APP], 'PASS-enzimos-flatpaks-prepared', flathub),
            ('duplicates', [BROWSER, BROWSER], 'PASS-enzimos-flatpaks-prepared', flathub),
        ):
            with self.subTest(name=name):
                ours = source(self.root, name, 'enzimos.flatpakrepo', apps, status)
                media = self.root / ('media-' + name)
                media.mkdir()
                with self.assertRaises(Invalid):
                    build_install_iso.stage_flatpaks(media, base, ours)
                self.assertEqual(list(media.iterdir()), [])

    def test_legacy_zen_export_supplies_runtimes_without_selecting_zen(self):
        zen = 'app.zen_browser.zen'
        flathub = source(self.root, 'fh', 'flathub.flatpakrepo', [zen])
        ours = source(self.root, 'ez', 'enzimos.flatpakrepo', [BROWSER],
                      'PASS-enzimos-flatpaks-prepared')
        media = self.root / 'media'
        media.mkdir()
        with self.assertRaisesRegex(Invalid, 'installer 0.2.0-3'):
            build_install_iso.stage_flatpaks(media, flathub, ours, installer_version=(0, 2, 0, 2))
        self.assertEqual(list(media.iterdir()), [])
        self.assertEqual(
            build_install_iso.stage_flatpaks(media, flathub, ours),
            ([], {'enzimos_flatpaks': [BROWSER]}),
        )
        self.assertTrue((media / 'flatpak/repo/config').is_file())
        self.assertEqual((media / 'flatpak/apps.txt').read_bytes(), b'')
        self.assertEqual((flathub / 'apps.txt').read_text().splitlines(), [zen])
        self.assertEqual(build_install_iso.stage_flatpaks(self.root / 'none', flathub), ([], {}))
        self.assertFalse((self.root / 'none').exists())

    def test_official_media_requires_the_signed_fleet_and_current_installer(self):
        apps = Path(build_install_iso.__file__).with_name('default-flatpaks.txt').read_text().splitlines()
        flathub = source(self.root, 'fh', 'flathub.flatpakrepo', [])
        ours = source(self.root, 'ez', 'enzimos.flatpakrepo', apps)
        commit = 'a' * 64
        (ours/'build.json').write_text(json.dumps({
            'status': 'PASS-enzimos-flatpaks-prepared',
            'provenance': build_install_iso.OFFICIAL_FLATPAK_MEDIA,
            'apps': apps,
            'commits': dict.fromkeys(apps, commit),
        }))
        fleet, runtimes, graphics = build_install_iso.offline_refs(apps)
        self.assertEqual((len(fleet), len(runtimes), len(graphics)), (len(apps) + 1, 14, 6))
        repo = ours/'usb/.ostree/repo/refs/mirrors/org.enzimos.Apps'
        for directory, collection, refs in (
            (ours, 'org.enzimos.Apps', fleet),
            (ours, 'org.flathub.Stable', runtimes),
            (flathub, 'org.flathub.Stable', graphics),
        ):
            for name in ['appstream2/x86_64', *refs]:
                ref = directory/'usb/.ostree/repo/refs/mirrors'/collection/name
                ref.parent.mkdir(parents=True, exist_ok=True)
                ref.write_text(commit + '\n')
        expected = build_install_iso.digest(ours/'enzimos.flatpakrepo')
        with patch.object(build_install_iso, 'ENZIMOS_DESCRIPTOR_SHA256', expected):
            with self.assertRaisesRegex(Invalid, '0.2.0-4'):
                build_install_iso.stage_flatpaks(self.root/'old', flathub, ours)
            self.assertEqual(
                build_install_iso.stage_flatpaks(self.root/'current', flathub, ours, installer_version=(0, 2, 1, 1)),
                ([], {'enzimos_flatpaks': apps}),
            )
            for directory in (ours, flathub):
                refs = directory/'usb/.ostree/repo/refs'
                for name in ('mirrors/org.flathub.Stable/runtime/org.example.Driver/x86_64/1',
                             'heads/undeclared'):
                    extra = refs/name
                    extra.parent.mkdir(parents=True, exist_ok=True)
                    extra.write_text(commit)
                    with self.assertRaisesRegex(Invalid, 'unexpected .*' + extra.name):
                        build_install_iso.stage_flatpaks(self.root/'extra', flathub, ours,
                                                        installer_version=(0, 2, 0, 4))
                    extra.unlink()
                index = refs/'mirrors/org.flathub.Stable/appstream2/x86_64'
                index.unlink()
                with self.assertRaisesRegex(Invalid, 'missing .*appstream2'):
                    build_install_iso.stage_flatpaks(self.root/'missing', flathub, ours,
                                                    installer_version=(0, 2, 0, 4))
                index.write_text(commit)
            (repo/f'app/{BROWSER}/x86_64/stable').write_text('b' * 64)
            with self.assertRaisesRegex(Invalid, f'stable deployment for {BROWSER}'):
                build_install_iso.stage_flatpaks(self.root/'changed', flathub, ours, installer_version=(0, 2, 0, 4))

    def test_each_sideload_carries_its_platform_graphics_extensions(self):
        def ref(directory, name, collection='org.flathub.Stable'):
            path = directory / 'usb/.ostree/repo/refs/mirrors' / collection / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('0' * 64 + '\n')
        platform = 'runtime/org.freedesktop.Platform/x86_64/26.08'
        gl = 'runtime/org.freedesktop.Platform.GL.default/x86_64/26.08'
        va = 'runtime/org.freedesktop.Platform.VAAPI.Intel/x86_64/26.08'
        flathub = source(self.root, 'fh', 'flathub.flatpakrepo', [FLATHUB_APP])
        for name, refs, collection, accepted in (
            ('complete', [platform, gl, gl + '-extra', va], 'org.flathub.Stable', True),
            ('apps-only', [], 'org.flathub.Stable', True),
            ('without-gl', [platform, va], 'org.flathub.Stable', False),
            ('without-extra', [platform, gl, va], 'org.flathub.Stable', False),
            ('without-vaapi', [platform, gl, gl + '-extra'], 'org.flathub.Stable', False),
            ('wrong-collection', [platform, gl, gl + '-extra', va], 'org.enzimos.Apps', False),
        ):
            with self.subTest(name=name):
                ours = source(self.root, name, 'enzimos.flatpakrepo', [BROWSER],
                              'PASS-enzimos-flatpaks-prepared')
                for value in refs:
                    ref(ours, value, collection if value != platform else 'org.flathub.Stable')
                media = self.root / ('media-' + name)
                media.mkdir()
                if accepted:
                    build_install_iso.stage_flatpaks(media, flathub, ours)
                else:
                    with self.assertRaises(Invalid):
                        build_install_iso.stage_flatpaks(media, flathub, ours)
                    self.assertEqual(list(media.iterdir()), [])


if __name__ == '__main__':
    unittest.main()
