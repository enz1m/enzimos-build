# SPDX-License-Identifier: MIT
"""Admit the pacman-owned desktop as both a live tree and a target archive."""
import os
from pathlib import Path
import posixpath
import re
import shutil
import tarfile

from contract import Invalid, digest

NAME = 'enzimos-desktop-runtime'
MEDIA_FILE = 'desktop-runtime.pkg.tar.zst'
REQUIRED = (
    'usr/bin/enzimos-session',
    'usr/lib/enzimos-desktop/compositor/hyprland-current-build/enzimos-hyprland',
    'usr/lib/enzimos-desktop/compositor/shell-plugins/enzui-pointer-events.so',
    'usr/lib/enzimos-desktop/bin/enzimos-settings',
)


def unpack(package, destination):
    package = Path(package).resolve(strict=True)
    if not 0 < package.stat().st_size <= 512 * 1024**2:
        raise Invalid('bounded desktop runtime archive required')
    destination.mkdir()
    info, total, files, seen = None, 0, set(), set()
    with tarfile.open(package, 'r|zst') as archive:
        for member in archive:
            name = member.name
            path = Path(name)
            total += member.size
            if (path.as_posix() != name or path.is_absolute() or '..' in path.parts
                    or not path.parts or name in seen or member.uid or member.gid
                    or len(seen) >= 4096 or total >= 4 * 1024**3):
                raise Invalid(f'invalid desktop package member: {name}')
            seen.add(name)
            if name == '.PKGINFO' and member.isfile() and member.size < 64 * 1024:
                info = archive.extractfile(member).read().decode().splitlines()
                continue
            if name in ('.MTREE', '.BUILDINFO') and member.isfile():
                continue
            if path.parts[0] not in ('etc', 'usr'):
                raise Invalid(f'invalid desktop package path: {name}')
            target = destination / path
            if target.parent.resolve() != target.parent or target.is_symlink():
                raise Invalid(f'desktop payload crosses a symbolic link: {name}')
            if member.isdir() and (member.mode == 0o755 or (name.rstrip('/') == 'etc/sudoers.d' and member.mode == 0o750)):
                target.mkdir(parents=True, exist_ok=True)
                target.chmod(member.mode)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            if member.issym():
                link = member.linkname
                if link != '/dev/null' or not name.startswith('etc/systemd/system/'):
                    resolved = posixpath.normpath(posixpath.join(path.parent.as_posix(), link))
                    if not resolved.startswith(('etc/', 'usr/')):
                        raise Invalid(f'escaping desktop package link: {name}')
                target.symlink_to(link)
            elif member.islnk():
                source = destination/member.linkname
                if (member.linkname not in files or source.is_symlink() or not source.is_file()
                        or source.stat().st_mode & 0o7777 != member.mode):
                    raise Invalid(f'invalid desktop hardlink: {name}')
                os.link(source, target)
            elif member.isfile() and member.mode in (0o440, 0o644, 0o755):
                with archive.extractfile(member) as source, target.open('xb') as output:
                    shutil.copyfileobj(source, output)
                target.chmod(member.mode)
                os.utime(target, (member.mtime, member.mtime))
            else:
                raise Invalid(f'invalid desktop package file type or mode: {name}')
            files.add(name)
    names = [line.removeprefix('pkgname = ') for line in (info or []) if line.startswith('pkgname = ')]
    if len(names) != 1 or names[0] != NAME or 'arch = x86_64' not in info:
        raise Invalid('unexpected desktop package identity')
    releases = [int(match[1]) for line in info if (match := re.fullmatch(r'pkgver = 0\.1\.0-([1-9][0-9]{0,3})', line))]
    if len(releases) != 1 or not all((destination/path).exists() for path in REQUIRED):
        raise Invalid('desktop package release or payload incomplete')
    return {'release': releases[0], 'sha256': digest(package),
            **({'package_name': names[0]} if names[0] != NAME else {})}, files


def stage(package, receipt, media):
    destination = media / MEDIA_FILE
    shutil.copyfile(package, destination)
    if digest(destination) != receipt['sha256']:
        raise Invalid('desktop package bytes changed during ISO assembly')
