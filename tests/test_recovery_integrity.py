# SPDX-License-Identifier: MIT
import gzip
import hashlib
import os
from pathlib import Path
import runpy
import tempfile
import unittest

ENV = runpy.run_path(str(Path(__file__).resolve().parents[1]/'recovery-env/build-from-system.py'))


class RecoveryIntegrity(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.base/'out'
        self.root.mkdir()
        self.member = Path('usr/bin/restic')
        self.source = self.base/self.member
        self.source.parent.mkdir(parents=True)
        self.source.write_bytes(b'original')
        self.source.chmod(0o755)
        self.record = {b'uid': str(os.getuid()), b'gid': str(os.getgid()), b'mode': b'755',
                       b'type': b'file', b'size': b'8', b'sha256digest': hashlib.sha256(b'original').hexdigest().encode()}
        self.links = {}

    def copy(self, member=None):
        ENV['copy_member'](self.root, member or self.member, self.record, self.links, self.base)

    def test_tamper(self):
        self.source.write_bytes(b'Original')
        with self.assertRaisesRegex(ValueError, 'payload'):
            self.copy()

    def test_owner(self):
        self.record[b'uid'] = str(os.getuid()+1)
        with self.assertRaisesRegex(ValueError, 'metadata'):
            self.copy()

    def test_missing_restore_tool(self):
        self.source.unlink()
        with self.assertRaises(FileNotFoundError):
            self.copy()

    def test_duplicate(self):
        for name in ('one', 'two'):
            entry = self.base/name
            entry.mkdir()
            (entry/'files').write_text('%FILES%\nusr/bin/restic\n')
            with gzip.open(entry/'mtree', 'wt') as stream:
                stream.write('#mtree\n./usr/bin/restic type=file mode=755 uid=0 gid=0 size=8 '
                             f'sha256digest={hashlib.sha256(b"original").hexdigest()}\n')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            ENV['recovery_members']([self.base/'one', self.base/'two'], self.base/'desktop')

    def test_directory_mode_and_hardlinks(self):
        self.source.parent.chmod(0o750)
        directory = {**self.record, b'type': b'dir', b'mode': b'750'}
        ENV['copy_member'](self.root, self.member.parent, directory, self.links, self.base)
        alias = Path('usr/bin/alias')
        os.link(self.source, self.base/alias)
        self.copy()
        self.copy(alias)
        self.assertTrue((self.root/alias).samefile(self.root/self.member))
        self.assertEqual((self.root/alias.parent).stat().st_mode & 0o777, 0o750)
