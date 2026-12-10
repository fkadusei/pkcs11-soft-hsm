"""Meaningful negative gates for the isolated renewal procedure."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import tls_rotation as renewal


class RenewalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.material = renewal.certificates(Path(cls.temporary.name))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_new_leaf_uses_same_ca_and_has_new_key(self):
        m = self.material
        renewal.validate_pair(m['ca'], *m['old'])
        renewal.validate_pair(m['ca'], *m['new'])
        self.assertNotEqual(m['old'][1].read_bytes(), m['new'][1].read_bytes())

    def test_expired_wrong_name_and_mismatched_key_reject(self):
        m = self.material
        for pair in (m['expired'], m['wrong_name'], (m['new'][0], m['old'][1]),
                     (m['ca'], m['old'][1])):
            with self.subTest(pair=pair[0].name), self.assertRaises(RuntimeError):
                renewal.validate_pair(m['ca'], *pair)

    def test_foreign_trust_rejects_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            foreign = renewal.certificates(Path(directory))
            with self.assertRaises(RuntimeError):
                renewal.validate_pair(foreign['ca'], *self.material['new'])

    def test_failed_atomic_publish_keeps_old_credential_and_cleans_own_temporary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'collector.key'
            path.write_text('original synthetic access')
            with patch.object(renewal.os, 'replace', side_effect=OSError('interrupted')):
                with self.assertRaises(OSError):
                    renewal.atomic_private(path, 'new synthetic access')
            self.assertEqual(path.read_text(), 'original synthetic access')
            self.assertFalse(path.with_name('collector.key.next').exists())
            renewal.atomic_private(path, 'new synthetic access')
            self.assertEqual(path.read_text(), 'new synthetic access')
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_existing_staged_file_is_never_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'collector.key'
            staged = path.with_name('collector.key.next')
            staged.write_text('retained staged value')
            with self.assertRaises(FileExistsError):
                renewal.atomic_private(path, 'replacement')
            self.assertEqual(staged.read_text(), 'retained staged value')


if __name__ == '__main__':
    unittest.main()
