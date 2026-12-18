# SPDX-License-Identifier: MIT
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from build_iso import publish, sha256


class Publication(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.work/'out'
        self.output.mkdir()
        self.image = self.work/'image.iso'
        self.image.write_bytes(b'complete')
        (self.work/'build.json').write_text('{}')
        (self.work/'result.json').write_text('{}')
        self.result = {'iso': self.image.name, 'iso_sha256': sha256(self.image), 'iso_bytes': 8}

    def test_hash_failure_never_publishes(self):
        self.image.write_bytes(b'Complete')
        with self.assertRaisesRegex(ValueError, 'verification failed'):
            publish(self.work, self.output, self.result)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_sync_failure_never_publishes(self):
        with patch('build_iso.os.fsync', side_effect=OSError), self.assertRaises(OSError):
            publish(self.work, self.output, self.result)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_publish_with_and_without_existing_cache(self):
        publish(self.work, self.output, self.result)
        (self.output/'work').mkdir()
        publish(self.work, self.output, self.result)
        self.assertEqual((self.output/'image.iso.sha256').read_text().split()[1], 'image.iso')
        self.assertTrue((self.output/'work').is_dir())
        self.assertEqual((self.output/'image.iso.sha256').read_text().split()[0], sha256(self.output/'image.iso'))
