import unittest
from app.password_generator import generate_password


class PasswordGeneratorTest(unittest.TestCase):

    def test_password_length(self):
        password = generate_password()
        self.assertEqual(len(password), 32)

    def test_lowercase_exists(self):
        password = generate_password()
        self.assertTrue(any(c.islower() for c in password))

    def test_uppercase_exists(self):
        password = generate_password()
        self.assertTrue(any(c.isupper() for c in password))

    def test_number_exists(self):
        password = generate_password()
        self.assertTrue(any(c.isdigit() for c in password))

    def test_special_character_exists(self):
        password = generate_password()
        special_characters = "!@#$%^&*()-_=+"
        self.assertTrue(any(c in special_characters for c in password))


if __name__ == "__main__":
    unittest.main()