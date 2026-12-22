# SPDX-License-Identifier: MIT
"""Packaged backend boundaries/evidence without installing or launching services."""
import unittest
from unittest.mock import patch
import build_system_backend as package
from contract import Invalid


class BackendPackageTests(unittest.TestCase):

    def test_root_build_refuses_before_scheduling(self):
        with patch.object(package.os, 'geteuid', return_value=0), patch.object(package, 'constrain_job') as constrain:
            with self.assertRaisesRegex(Invalid, 'unprivileged'):package.build_backend('/unused')
            constrain.assert_not_called()

if __name__ == '__main__':unittest.main()
