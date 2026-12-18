#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Refresh both source trees in an extracted ISO runtime layout before packaging."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
from rust_installer_payload import WRAPPERS


def git(source, *arguments):
    return subprocess.check_output(['git', '-C', source, *arguments], text=True).strip()


# Directories whose every tracked file belongs in the layout: the ISO assembler installs the live
# installer files from here and checks the runtime resources against them, so a file added to or renamed
# in the source must be added there, and a file the source no longer tracks is dropped.
COMPLETE_DIRECTORIES = {'enzimos-installer': ('live',), 'enzimos-packages': ('packaging/rust/root',)}


REQUIRED = ('packaging/rust/PKGBUILD.in', 'packaging/rust/runtime.json')


def required_inputs(name):
    if name == 'enzimos-installer':
        return REQUIRED + tuple('packaging/rust/live/' + Path(path).stem for path in sorted(WRAPPERS))
    return REQUIRED


def replace(path, body, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        stream.write(body)
        os.fchmod(stream.fileno(), mode)
    os.replace(stream.name, path)


def verify(layout):
    receipt = json.loads((layout/'source-revisions.json').read_text())
    actual = {}
    for name in COMPLETE_DIRECTORIES:
        if (layout/name).is_symlink() or (layout/name).stat().st_mode & 0o7777 != 0o755:
            raise ValueError(f'invalid layout root: {name}')
        for path in (layout/name).rglob('*'):
            info = path.lstat()
            if path.is_symlink() or os.listxattr(path):
                raise ValueError(f'unsupported layout metadata: {path}')
            if path.is_dir():
                if info.st_mode & 0o7777 != 0o755:
                    raise ValueError(f'invalid layout directory: {path}')
                continue
            if not path.is_file() or info.st_nlink != 1:
                raise ValueError(f'invalid layout file: {path}')
            actual[str(path.relative_to(layout))] = [info.st_mode & 0o7777, hashlib.sha256(path.read_bytes()).hexdigest()]
        for required in required_inputs(name):
            if f'{name}/{required}' not in actual:
                raise ValueError(f'missing layout input: {name}/{required}')
    if actual != receipt['payload']:
        raise ValueError('runtime layout differs from the Git payload')


def stage(layout, installer, packages):
    receipt = layout/'source-revisions.json'
    revisions = json.loads(receipt.read_text())
    payload = {}
    for name, source in [('enzimos-installer', installer), ('enzimos-packages', packages)]:
        if git(source, 'status', '--porcelain'):
            raise ValueError(f'{name} checkout has uncommitted changes')
        tree = layout/name
        if tree.is_symlink() or not tree.is_dir():
            raise ValueError(f'invalid layout root: {tree}')
        for path in sorted(tree.rglob('*'), reverse=True):
            if path.is_symlink():
                raise ValueError(f'symlink in layout: {path}')
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink()
        revision = git(source, 'rev-parse', 'HEAD')
        rows = git(source, 'ls-tree', '-rz', revision, '--', *required_inputs(name), *COMPLETE_DIRECTORIES[name])
        for row in rows.split(chr(0)):
            if not row:
                continue
            header, relative = row.split(chr(9), 1)
            mode, kind, oid = header.split()
            if kind != 'blob' or mode not in ('100644', '100755'):
                raise ValueError(f'invalid layout member: {relative}')
            body = subprocess.check_output(['git', '-C', source, 'cat-file', 'blob', oid])
            permissions = int(mode, 8) & 0o777
            replace(tree/relative, body, permissions)
            payload[f'{name}/{relative}'] = [permissions, hashlib.sha256(body).hexdigest()]
        for directory in (tree, *tree.rglob('*')):
            if directory.is_dir():
                directory.chmod(0o755)
        revisions[name] = revision
    revisions['payload'] = payload
    replace(receipt, (json.dumps(revisions, indent=2) + chr(10)).encode(), 0o644)
    verify(layout)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('layout', type=Path)
    parser.add_argument('installer', type=Path)
    parser.add_argument('packages', type=Path)
    args = parser.parse_args()
    stage(args.layout, args.installer, args.packages)
