import unittest

from app.encryption import generate_encryption_key
from app.key_protection import protect_key, unprotect_key


class KeyProtectionTest(unittest.TestCase):

    def setUp(self):
        self.key = generate_encryption_key()

    def test_key_protection_and_recovery(self):
        protected_key = protect_key(self.key)
        recovered_key = unprotect_key(protected_key)
        self.assertEqual(recovered_key, self.key)

    def test_protected_key_is_not_raw_key(self):
        protected_key = protect_key(self.key)
        self.assertNotEqual(protected_key.encode(), self.key)

    def test_invalid_key_length(self):
        with self.assertRaises(ValueError):
            protect_key(b"short")

    def test_recovered_key_length(self):
        protected_key = protect_key(self.key)
        recovered_key = unprotect_key(protected_key)
        self.assertEqual(len(recovered_key), 32)


if __name__ == "__main__":
    unittest.main()