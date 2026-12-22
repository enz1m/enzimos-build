# SPDX-License-Identifier: MIT
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from contract import Invalid
from prepare_target_lab import public_cache, PACMAN_CONFIG, GPG_CONFIG


class TargetLabTests(unittest.TestCase):

    def test_public_cache_rejects_missing_quorum_before_gpg(self):
        with tempfile.TemporaryDirectory() as tmp, patch('prepare_target_lab.execute') as execute:
            record = {'signature': {'signature_valid': True, 'certifications': [{'masters': ['one', 'two']}]}}
            with self.assertRaises(Invalid):
                public_cache(Path(tmp) / 'cache', Path(tmp), Path(tmp), [record])
            execute.assert_not_called()
        self.assertIn('LocalFileSigLevel = Required TrustedOnly', PACMAN_CONFIG)
        self.assertNotIn('Never', PACMAN_CONFIG)
        self.assertNotIn('Server', PACMAN_CONFIG)
        self.assertIn('trust-model direct', GPG_CONFIG)
        self.assertIn('no-autostart', GPG_CONFIG)

if __name__ == '__main__':
    unittest.main()
