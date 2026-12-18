# SPDX-License-Identifier: MIT
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_iso


class IsoInputTests(unittest.TestCase):
    def test_refresh_replaces_the_staged_archive_and_signature(self):
        with tempfile.TemporaryDirectory() as temporary:
            cache = Path(temporary) / 'cache'
            packages = Path(temporary) / 'packages'
            cache.mkdir()
            packages.mkdir()
            url = 'https://example.org/package'
            for data in (b'first', b'second'):
                record = {'url': url, 'sha256_from_metadata': hashlib.sha256(data).hexdigest()}

                def download(source, target):
                    target.write_bytes(data + (b'.sig' if source.endswith('.sig') else b''))

                with patch.object(build_iso, 'fetch', side_effect=download) as fetch:
                    build_iso.stage_arch_pair(record, cache, packages)
                    build_iso.stage_arch_pair(record, cache, packages)
                    self.assertEqual(fetch.call_count, 2)
                for suffix in ('', '.sig'):
                    staged = packages / ('package' + suffix)
                    self.assertEqual(staged.read_bytes(), data + suffix.encode())
                    self.assertTrue(staged.samefile(cache / staged.name))

    def test_only_lapis_media_require_the_fingerprint_plugin_and_loader(self):
        pair = {'libfprint-tod-enzimos', 'enzimos-driver-fpmcu-tod'}
        generic = set(build_iso.required_components())
        self.assertTrue(pair.isdisjoint(generic | set(build_iso.OPTIONAL_COMPONENTS)))
        self.assertEqual(set(build_iso.required_components(lapis_fingerprint=True)), generic | pair)
