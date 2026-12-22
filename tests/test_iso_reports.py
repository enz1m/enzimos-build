# SPDX-License-Identifier: MIT
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import iso_reports
import native_apps_payload
from contract import Invalid


def package(path, name, version, members, relations=''):
    info = f'pkgname = {name}\npkgver = {version}\narch = x86_64\n{relations}'
    with tarfile.open(path, 'w:zst') as archive:
        for member, (data, mode) in {'.PKGINFO': (info.encode(), 0o644), **members}.items():
            item = tarfile.TarInfo(member)
            if isinstance(data, str):
                item.type, item.linkname = tarfile.SYMTYPE, data
                archive.addfile(item)
                continue
            item.size, item.mode = len(data), mode
            archive.addfile(item, io.BytesIO(data))
    return path


class IsoReports(unittest.TestCase):

    def test_wrong_package_name_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = package(Path(temporary) / 'other.pkg.tar.zst', 'enzimos-other', '1-1',
                              {'usr/bin/other': (b'x', 0o755)})
            with self.assertRaises(Invalid):
                iso_reports.native_report('mount', archive)

if __name__ == '__main__':
    unittest.main()
