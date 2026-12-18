# SPDX-License-Identifier: MIT
"""Strict reader for pacman's installed BSD mtree records."""
import errno
import gzip
import hashlib
import os
from pathlib import Path
import re
import stat
import struct


def decode(value):
    if re.search(rb'\\(?![0-3][0-7]{2})', value):
        raise ValueError(f'invalid mtree escape {value!r}')
    return os.fsdecode(re.sub(rb'\\([0-3][0-7]{2})', lambda m: bytes([int(m[1], 8)]), value))


def inventory(package):
    defaults = {}
    seen = set()
    with gzip.open(package/'mtree') as source:
        if source.readline().strip() != b'#mtree':
            raise ValueError(f'invalid mtree header in {package}')
        for line in source:
            if not line.strip() or line.startswith(b'#'):
                continue
            name, *fields = line.split()
            attrs = {}
            for field in fields:
                key, value = field.split(b'=', 1)
                if key in attrs or not value or key not in (
                        b'type', b'mode', b'uid', b'gid', b'time', b'size',
                        b'link', b'sha256digest', b'md5digest'):
                    raise ValueError(f'invalid mtree field {field!r}')
                attrs[key] = value
            if name == b'/set' and attrs:
                defaults.update(attrs)
                continue
            relative = decode(name.removeprefix(b'./'))
            if not name.startswith(b'./') or any(p in ('', '.', '..') for p in relative.split('/')):
                raise ValueError(f'unsafe package path {relative}')
            if relative in seen:
                raise ValueError(f'duplicate path {relative} in {package}')
            seen.add(relative)
            record = defaults | attrs
            kind = record[b'type']
            if kind not in (b'dir', b'file', b'link'):
                raise ValueError(f'unknown type for {relative}')
            if kind == b'file':
                if int(record[b'size']) < 0 or not re.fullmatch(rb'[a-f0-9]{64}', record[b'sha256digest']):
                    raise ValueError(f'invalid file record for {relative}')
            if kind == b'link':
                decode(record[b'link'])
            if relative not in ('.PKGINFO', '.BUILDINFO', '.INSTALL', '.CHANGELOG', '.MTREE'):
                yield Path(relative), record
    if not seen:
        raise ValueError(f'empty mtree in {package}')


# BSD mtree omits xattrs. Require the exact effective/permitted sets installed by package hooks.
CAPS = {'usr/bin/rcp': 1 << 10, 'usr/bin/rlogin': 1 << 10, 'usr/bin/rsh': 1 << 10,
        'usr/bin/newgidmap': 1 << 6, 'usr/bin/newuidmap': 1 << 7,
        'usr/lib/gstreamer-1.0/gst-ptp-helper': (1 << 10) | (1 << 12)}


def capability(path):
    try:
        return os.getxattr(path, 'security.capability', follow_symlinks=False)
    except OSError as error:
        if error.errno != errno.ENODATA:
            raise
        return None


def check(path, relative, record, generated=None, metadata=None):
    info = path.lstat()
    kind = record[b'type']
    expected = (int(record[b'mode'], 8), int(record[b'uid']), int(record[b'gid']))
    actual = (stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)
    if actual != (metadata or expected):
        raise ValueError(f'{relative}: metadata {actual} expected {metadata or expected}')
    bits = CAPS.get(str(relative))
    if capability(path) != (struct.pack('<5I', 0x02000001, bits, 0, 0, 0) if bits else None):
        raise ValueError(f'{relative}: capability mismatch')
    if kind == b'dir' and stat.S_ISDIR(info.st_mode):
        return
    if kind == b'link' and stat.S_ISLNK(info.st_mode) and os.readlink(path) == decode(record[b'link']):
        return
    if kind == b'file' and stat.S_ISREG(info.st_mode):
        with path.open('rb') as data:
            if generated:
                body = data.read()
                if relative == Path('etc/shadow'):
                    body = re.sub(rb'^([^:]+:[^:]*:)[0-9]{5}:', rb'\1D:', body, flags=re.M)
                if hashlib.sha256(body).hexdigest() == generated:
                    return
            elif info.st_size == int(record[b'size']) and hashlib.file_digest(
                    data, 'sha256').hexdigest() == record[b'sha256digest'].decode():
                return
    raise ValueError(f'{relative}: package payload mismatch')
