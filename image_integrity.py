# SPDX-License-Identifier: MIT
"""Verify the sealed shared root and bind the final ISO to its readback."""
import hashlib
from pathlib import Path
import re
import runpy
import subprocess
import tempfile

tree = runpy.run_path(str(Path(__file__).parent/'recovery-env/package_tree.py'))
# Package hooks populate accounts, PAM and desktop defaults before sealing.
# Require reviewed output hashes even for those generated files.
GENERATED = {
    # sysusers creates the locked service accounts and groups.
    "etc/group": "bcc5a29698d45513d2cc5761e6f7f90bcacfbc8d3ffc6a015bdaeb374c29a6fb",
    "etc/gshadow": "0369b1e9f919992c70afc2d23fe59058481e24714eeaa2ecf89a241a1896b126",
    # The retained mDNS default enables local host discovery.
    "etc/nsswitch.conf": "1ac72e1fddec16ca44fb4316bf33116683a89e31a1b5c5d1c8be2cf52a8ffe94",
    "etc/passwd": "4e78c845578d8391db40bd781238dcbc569c31f6dc941d172ce1311492a3a90b",
    "etc/shadow": "706d56a4e77f022963d80320ab75ea05076ac83f8fb58a6fb2de228c2dd78fe2",
    # Installed shells register their login paths.
    "etc/shells": "028b34c477363c0265a628eb4f85134acf6e7f7e304c2c885aa04cdc2e063e8b",
    # Native policy configures the login, lock and password stacks and session environment.
    "etc/pam.d/greetd": "993652a6dcb74719d9efad740a4aef61d2e9a9063bfce0a77db40f70f592eff1",
    "etc/pam.d/enzimos-lock": "dc85b16760ba62f5796b1cb6c2558101f27ae28309bcbab80751444ab9db1a3d",
    "etc/pam.d/passwd": "a23b05c9479e238e6f3bc063bcbfa41f60d11d33a182a623b6805cded65987e7",
    "etc/pam.d/login": "1b07ee301d7a3c8e9b966f8b526c80b0e2eea7571c9994dbe989fc3ee521aca3",
    "etc/environment": "3948a544097e282f9061372c08c4c1b1d5a2e42484a01e7ff9f320ec7bd7b3c0",
    # The scanner default selects the packaged discovery backends.
    "etc/sane.d/dll.conf": "9a3b443cb2dd4cb3a73479edd821633db7ae86a7bb51cb36524fd6ca85d5d473",
}


def verify_root(root, expected=None):
    root = Path(root).resolve(strict=True)
    database = root/'var/lib/pacman/local'
    packages = set()
    owners = {}
    errors = []
    count = 0
    for package in sorted(database.iterdir()):
        if package.name == 'ALPM_DB_VERSION':
            continue
        if package.is_symlink() or not (package/'desc').read_bytes():
            raise ValueError(f'invalid package database entry {package}')
        packages.add(package.name)
        files = (package/'files').read_text().split('\n\n')[0].splitlines()
        if not files:
            files = ['%FILES%']
        if files[0] != '%FILES%':
            raise ValueError(f'invalid files list in {package}')
        members = set()
        for relative, record in tree['inventory'](package):
            directory = record[b'type'] == b'dir'
            members.add(str(relative) + ('/' if directory else ''))
            if relative in owners and not (owners[relative] and directory):
                raise ValueError(f'duplicate path {relative}')
            owners[relative] = directory
            count += int(not directory)
            try:
                tree['check'](root/relative, relative, record, GENERATED.get(str(relative)),
                              DIRECTORY_POLICY.get(str(relative)))
            except ValueError as error:
                errors.append(f'{package.name}: {error}')
        if len(files)-1 != len(members) or members != set(files[1:]):
            raise ValueError(f'{package}: inventory mismatch {members.symmetric_difference(files[1:])}')
    if not count or (expected is not None and packages != expected):
        raise ValueError('incomplete package database')
    if errors:
        raise ValueError('\n'.join(errors[:50]))
    if expected is not None:
        verify_defaults(root)
    verify_launchers(root)
    return count


# tmpfiles assigns the service groups after package extraction.
DIRECTORY_POLICY = {'etc/polkit-1/rules.d': (0o750, 0, 102), 'var/log/journal': (0o2755, 0, 981)}


def verify_launchers(root):
    root = Path(root).resolve(strict=True)
    wrappers = list((root / "usr/bin").iterdir())
    recovery = root / "usr/lib/enzimos-recovery-compositor"
    if recovery.is_dir():
        wrappers.extend([recovery / "Hyprland", recovery / "hyprctl"])
    for wrapper in wrappers:
        if wrapper.is_symlink() or not wrapper.is_file():
            continue
        with wrapper.open("rb") as stream:
            header = stream.read(4096)
        if not header.startswith(b"#!/bin/sh\nLD_LIBRARY_PATH="):
            continue
        match = re.search(rb' exec (/usr/lib/[^ ]+) "\$@"\n', header)
        if not match:
            raise ValueError(f"Malformed launcher: {wrapper}")
        target = root / match[1].decode().lstrip("/")
        if (not target.is_file() or not target.resolve().is_relative_to(root)
                or target.samefile(wrapper) or not target.stat().st_mode & 0o111):
            raise ValueError(f"Invalid launcher target: {wrapper} -> {target}")
        with target.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                raise ValueError(f"Expected ELF: {wrapper} -> {target}")


def verify_defaults(root):
    for name in ('var/log/pacman.log', 'var/lib/systemd/random-seed', 'var/cache/ldconfig/aux-cache'):
        try:
            (root/name).lstat()
        except FileNotFoundError:
            continue
        raise ValueError(f'unsanitized system state: {name}')
    machine = root/'etc/machine-id'
    info = machine.lstat()
    if (info.st_mode, info.st_uid, info.st_gid, info.st_size) != (0o100444, 0, 0, 0):
        raise ValueError('invalid sanitized machine identity')
    template = (root/'usr/share/mkinitcpio/hook.preset').read_bytes()
    for kernel in ('linux', 'linux-lts'):
        path = root/'etc/mkinitcpio.d'/f'{kernel}.preset'
        info = path.lstat()
        if ((info.st_mode, info.st_uid, info.st_gid) != (0o100644, 0, 0)
                or path.read_bytes() != template.replace(b'%PKGBASE%', kernel.encode())):
            raise ValueError(f'wrong generated kernel preset for {kernel}')


def verify_seal(work, expected, archives):
    from contract import digest
    image = work/'live.sfs'
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        root = Path(temporary)/'readback'
        subprocess.run(['unsquashfs', '-strict-errors', '-no-progress', '-d', root, image], check=True)
        for package, archive in archives.items():
            original = subprocess.check_output(['bsdtar', '-qxOf', archive, '.MTREE'])
            if original != (root/'var/lib/pacman/local'/package/'mtree').read_bytes():
                raise ValueError(f'changed package mtree for {package}')
        count = verify_root(root, {f'{name}-{version}' for name, version in expected.items()})
        print(f'Verified {count} sealed package files and links', flush=True)
    (work/'verified.sha256').write_text(digest(image) + '\n')


def verify_media(iso, system_image):
    expected = (system_image/'verified.sha256').read_text().strip()
    with tempfile.TemporaryDirectory(dir=iso.parent) as temporary:
        image = Path(temporary)/'live.sfs'
        subprocess.run(['xorriso', '-abort_on', 'WARNING', '-osirrox', 'on', '-indev', iso,
                        '-extract', '/enzimos/live.sfs', image], check=True)
        with image.open('rb') as stream:
            if hashlib.file_digest(stream, 'sha256').hexdigest() != expected:
                raise ValueError('final ISO differs from verified shared image')
