# SPDX-License-Identifier: MIT
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from contract import Invalid
from recovery_env import check_ownership, closure, index, sha


class Selection(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def archive(self, name, arch='x86_64'):
        path = self.root/(name + '.pkg.tar.zst')
        with tarfile.open(path, 'w:zst') as stream:
            info = f'pkgname = {name}\npkgver = 1\narch = {arch}\nprovides = choice=1\n'
            for rel, data in [('.PKGINFO', info.encode()), ('usr/bin/tool', b'payload')]:
                member = tarfile.TarInfo(rel)
                member.size = len(data)
                stream.addfile(member, io.BytesIO(data))
        return {'filename': path.name, 'sha256': sha(path)}

    def test_conflicts_and_providers(self):
        a, b = self.archive('one'), self.archive('two')
        for order in ([a, b], [b, a]):
            packages, provided = index([self.root], {'packages': order})
            with self.assertRaisesRegex(Invalid, 'ambiguous'):
                closure(packages, provided, ['choice'], {})
            self.assertEqual(closure(packages, provided, ['choice'], {'choice': 'two'}), ['two'])
            with patch('build_iso.vercmp', return_value=-1), self.assertRaisesRegex(Invalid, 'satisfy'):
                closure(packages, provided, ['choice>=2'], {'choice': 'one'})
            with self.assertRaisesRegex(Invalid, 'duplicate'):
                check_ownership(record[0] for record in packages.values())

    def test_foreign_or_changed(self):
        row = self.archive('other', 'aarch64')
        with self.assertRaisesRegex(Invalid, 'foreign'):
            index([self.root], {'packages': [row]})
        row['sha256'] = '0'*64
        with self.assertRaisesRegex(Invalid, 'changed'):
            index([self.root], {'packages': [row]})
