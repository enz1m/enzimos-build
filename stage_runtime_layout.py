#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Refresh both source trees in an extracted ISO runtime layout before packaging."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess


def git(source, *arguments):
    return subprocess.check_output(['git', '-C', source, *arguments], text=True).strip()


# Directories whose every tracked file belongs in the layout: the ISO assembler installs the live
# installer files from here, so a file added to the installer must be added, not only refreshed.
COMPLETE_DIRECTORIES = {'enzimos-installer': ('live',)}


def stage(layout, installer, packages):
    receipt = layout / 'source-revisions.json'
    revisions = json.loads(receipt.read_text())
    overlays = []
    for name, source in [('enzimos-installer', installer), ('enzimos-packages', packages)]:
        if git(source, 'status', '--porcelain'):
            raise ValueError(f'{name} checkout has uncommitted changes')
        tree = layout / name
        members = sorted(path for path in tree.rglob('*') if path.is_file())
        if not members:
            raise ValueError(f'{name} layout payload is missing')
        revision = git(source, 'rev-parse', 'HEAD')
        for directory in COMPLETE_DIRECTORIES.get(name, ()):
            for relative in git(source, 'ls-files', '-z', '--', directory).split('\0'):
                destination = tree / relative
                if relative and destination not in members:
                    members.append(destination)
        for destination in members:
            relative = destination.relative_to(tree)
            git(source, 'ls-files', '--error-unmatch', '--', relative)
            member = source / relative
            if member.is_symlink() or destination.is_symlink() or not member.is_file():
                raise ValueError(f'{name} layout member is not a regular file: {relative}')
            overlays.append((member, destination))
        revisions[name] = revision
    for member, destination in overlays:
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(member, destination)
        # The checkout's umask must not reach the package: keep only the executable bit.
        destination.chmod(0o755 if member.stat().st_mode & 0o100 else 0o644)
    receipt.write_text(json.dumps(revisions, indent=2) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('layout', type=Path)
    parser.add_argument('installer', type=Path)
    parser.add_argument('packages', type=Path)
    args = parser.parse_args()
    stage(args.layout, args.installer, args.packages)
