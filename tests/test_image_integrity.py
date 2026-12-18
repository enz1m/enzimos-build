# SPDX-License-Identifier: MIT
import gzip
import hashlib
import os
from pathlib import Path
import tempfile
import unittest

from image_integrity import verify_root


class Integrity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.package = self.root/'var/lib/pacman/local/example'
        self.package.mkdir(parents=True)
        (self.package/'desc').write_text('%NAME%\nexample\n')
        (self.package/'files').write_text('%FILES%\nusr/bin/example\n')
        self.path = self.root/'usr/bin/example'
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(b'original')
        self.path.chmod(0o755)
        self.record = ('./usr/bin/example type=file mode=755 size=8 '
                       f'uid={os.getuid()} gid={os.getgid()} sha256digest={hashlib.sha256(b"original").hexdigest()}\n')
        self.write(self.record)
        self.assertEqual(verify_root(self.root), 1)

    def write(self, records):
        with gzip.open(self.package/'mtree', 'wt') as stream:
            stream.write('#mtree\n' + records)

    def test_tampered(self):
        self.path.write_bytes(b'Original')
        with self.assertRaisesRegex(ValueError, 'payload'):
            verify_root(self.root)

    def test_owner(self):
        self.write(self.record.replace(f'uid={os.getuid()}', f'uid={os.getuid()+1}'))
        with self.assertRaisesRegex(ValueError, 'metadata'):
            verify_root(self.root)

    def test_missing(self):
        self.path.unlink()
        with self.assertRaises(FileNotFoundError):
            verify_root(self.root)

    def test_duplicate(self):
        self.write(self.record * 2)
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            verify_root(self.root)

    def test_malformed(self):
        self.write(self.record + 'bad\n')
        with self.assertRaises(ValueError):
            verify_root(self.root)
