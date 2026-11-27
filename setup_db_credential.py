from getpass import getpass
from app.credential_store import store_credential

def main():
    username = input("Database username: ")
    password = getpass("Database password: ")

    store_credential(
        name="postgres_finops_app",
        username=username,
        password=password
    )

    print("Database credential stored securely.")

if __name__ == "__main__":
    main()