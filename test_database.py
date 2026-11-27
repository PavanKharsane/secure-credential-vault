from app.database import log_credential_access, get_access_logs

def main():
    print("Testing database INSERT...")

    log_credential_access(
        application_name="SecureCredentialVault",
        access_status="PYTHON_SUCCESS"
    )

    print("Insert successful!")

    print("\nTesting database SELECT...")

    records = get_access_logs()

    for record in records:
        print(record)

if __name__ == "__main__":
    main()