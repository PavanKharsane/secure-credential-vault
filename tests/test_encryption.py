import unittest

from app.encryption import (
    generate_encryption_key,
    encrypt_data,
    decrypt_data,
)


class EncryptionTest(unittest.TestCase):

    def setUp(self):
        self.key = generate_encryption_key()
        self.password = "Demo_DB_Password_2026!Secure"

    def test_encryption_decryption(self):
        encrypted = encrypt_data(self.key, self.password)
        decrypted = decrypt_data(self.key, encrypted)

        self.assertEqual(decrypted, self.password)

    def test_encrypted_data_is_not_plaintext(self):
        encrypted = encrypt_data(self.key, self.password)

        self.assertNotEqual(encrypted, self.password)

    def test_unique_ciphertext_for_same_plaintext(self):
        encrypted_1 = encrypt_data(self.key, self.password)
        encrypted_2 = encrypt_data(self.key, self.password)

        self.assertNotEqual(encrypted_1, encrypted_2)

    def test_invalid_key_length(self):
        invalid_key = b"short"

        with self.assertRaises(ValueError):
            encrypt_data(invalid_key, self.password)

    def test_tampered_ciphertext_detection(self):
        encrypted = encrypt_data(self.key, self.password)

        tampered = encrypted[:-4] + "AAAA"

        with self.assertRaises(Exception):
            decrypt_data(self.key, tampered)


if __name__ == "__main__":
    unittest.main()