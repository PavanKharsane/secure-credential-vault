import secrets
import string


def generate_password(length: int = 32) -> str:
    if length < 16:
        raise ValueError("Password length must be at least 16 characters.")

    special_characters = "!@#$%^&*()-_=+"
    characters = string.ascii_letters + string.digits + special_characters

    password = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(special_characters),
    ]

    password.extend(
        secrets.choice(characters)
        for _ in range(length - len(password))
    )

    secrets.SystemRandom().shuffle(password)

    return "".join(password)