# SPDX-License-Identifier: MIT
"""Package hooks must not fail a managed live update.

A managed live update treats a failed post-transaction hook as an interrupted
transaction, which selects the restore point and refuses later updates.
"""
import pathlib
import re
import shlex
import subprocess
import tempfile
import unittest

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]


class PackageHookTest(unittest.TestCase):
    def test_hooks_report_and_ignore_a_failure(self):
        hooks = sorted(REPOSITORY.glob('*/*.hook'))
        self.assertTrue(hooks)
        for hook in hooks:
            with self.subTest(hook=hook.name), tempfile.TemporaryDirectory() as empty:
                text = hook.read_text()
                self.assertNotIn('AbortOnFail', text)
                words = shlex.split(re.search(r'^Exec = (.*)$', text, re.M)[1])
                self.assertEqual(words[:2], ['/usr/bin/sh', '-c'])
                self.assertTrue(words[2].rstrip().endswith('; exit 0'), words[2])
                # Point the wrapped program at a missing path; keep the wrapper.
                command = re.sub(r'^\S+', f'{empty}/missing', words[2], count=1)
                result = subprocess.run(
                    ['/usr/bin/sh', '-c', command], env={'PATH': empty},
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('continuing', result.stderr)


if __name__ == '__main__':
    unittest.main()
