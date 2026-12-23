#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare signed default Flatpaks and their runtimes for offline installation."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.request import urlopen

from build_install_iso import (
    ENZIMOS_DESCRIPTOR_SHA256, OFFICIAL_FLATPAK_MEDIA, offline_refs, verify_offline_refs,
)

HERE = Path(__file__).resolve().parent
ENZIMOS_DESCRIPTOR = 'https://flatpak.enzim.dev/enzim.flatpakrepo'


def run(env, *args, capture=False):
    return subprocess.run(
        ['flatpak', *map(str, args)], env=env, check=True, text=True,
        stdout=subprocess.PIPE if capture else None,
    ).stdout


def prepare(output, flathub_descriptor, sideloads, enzimos_url=None):
    apps = (HERE / 'default-flatpaks.txt').read_text().splitlines()
    output.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(output):
        raise ValueError(f'Choose a new output directory: {output}')
    with tempfile.TemporaryDirectory(prefix='.flatpak-media-', dir=output.parent) as temporary:
        root = Path(temporary)
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(('FLATPAK_', 'LC_', 'OSTREE_'))} | {
            'LANG': 'C.UTF-8', 'LC_ALL': 'C.UTF-8', 'LANGUAGE': 'en', 'TZ': 'UTC',
            'FLATPAK_USER_DIR': str(root / 'user'),
            'FLATPAK_GL_DRIVERS': 'default',
            'FLATPAK_SYSTEM_DIR': str(root / 'system'),
            'FLATPAK_CONFIG_DIR': str(root / 'etc'),
            'XDG_DATA_HOME': str(root / 'data'),
            'XDG_CACHE_HOME': str(root / 'cache'),
            'XDG_CONFIG_HOME': str(root / 'config'),
        }
        export = root / 'media'
        flathub, enzimos = export / 'flathub', export / 'enzimos'
        flathub.mkdir(parents=True)
        enzimos.mkdir()
        shutil.copyfile(flathub_descriptor, flathub / 'flathub.flatpakrepo')
        with urlopen(ENZIMOS_DESCRIPTOR, timeout=20) as response:
            descriptor = response.read(128 * 1024)
        if hashlib.sha256(descriptor).hexdigest() != ENZIMOS_DESCRIPTOR_SHA256:
            raise ValueError('The public enzim Apps Flatpak descriptor has changed')
        (enzimos / 'enzim.flatpakrepo').write_bytes(descriptor)

        for directory, name, collection in (
            (flathub, 'flathub', 'org.flathub.Stable'),
            (enzimos, 'enzim', 'dev.enzim.Apps'),
        ):
            run(env, 'remote-add', '--user', '--from', '--no-follow_redirect',
                '--no-authenticator-install', name, directory / f'{name}.flatpakrepo')
            run(env, 'remote-modify', '--user', f'--collection-id={collection}', name)
        if enzimos_url:
            run(env, 'remote-modify', '--user', '--no-follow-redirect', f'--url={enzimos_url}', 'enzim')

        cached = [f'--sideload-repo={source.resolve(strict=True)}' for source in sideloads]
        install = ['install', '--user', '--noninteractive', '--arch=x86_64', '--no-related', *cached]
        fleet, runtimes, graphics = offline_refs(apps)
        run(env, *install, 'flathub', *runtimes)
        run(env, *install, 'enzim', *fleet)

        for directory, selection in (
            (enzimos, [*fleet, *runtimes]),
            (flathub, graphics),
        ):
            usb = directory / 'usb'
            repo = usb / '.ostree/repo'
            repo.mkdir(parents=True)
            subprocess.run(['ostree', f'--repo={repo}', 'init', '--mode=archive'], env=env, check=True)
            subprocess.run(['ostree', f'--repo={repo}', 'config', 'set',
                            'core.min-free-space-size', '2GB'], env=env, check=True)
            run(env, 'create-usb', '--user', usb, *selection)
            subprocess.run(['ostree', f'--repo={repo}', 'config', 'unset',
                            'core.min-free-space-size'], env=env, check=True)
            verify_offline_refs(repo, apps, graphics_only=directory == flathub)

        (flathub / 'apps.txt').touch()
        (enzimos / 'apps.txt').write_text(''.join(f'{app}\n' for app in apps))
        commits = {app: run(env, 'info', '--user', '--show-commit', app, capture=True).strip()
                   for app in apps}
        (enzimos / 'build.json').write_text(json.dumps({
            'status': 'PASS-enzimos-flatpaks-prepared', 'provenance': OFFICIAL_FLATPAK_MEDIA,
            'apps': apps, 'commits': commits, 'descriptor_sha256': ENZIMOS_DESCRIPTOR_SHA256,
        }, indent=2) + '\n')
        export.rename(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--flathub-descriptor', type=Path, required=True)
    parser.add_argument('--sideload-repo', type=Path, action='append', default=[])
    args = parser.parse_args()
    prepare(args.output.resolve(), args.flathub_descriptor, args.sideload_repo)


if __name__ == '__main__':
    main()
