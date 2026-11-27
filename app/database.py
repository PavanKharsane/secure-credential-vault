import psycopg
from psycopg.rows import dict_row
from psycopg import sql

from app.credential_store import retrieve_credential


DB_CONFIG = {
    "host": "localhost",
    "port": 5432,
    "dbname": "finops_demo",
}


def get_connection():
    credential = retrieve_credential("postgres_finops_app")

    return psycopg.connect(
        **DB_CONFIG,
        user=credential["username"],
        password=credential["password"],
        row_factory=dict_row,
    )


def update_database_password(username: str, new_password: str) -> None:
    if not isinstance(username, str) or not username.strip():
        raise ValueError("Database username is invalid.")
    if not isinstance(new_password, str) or not new_password:
        raise ValueError("Database password is invalid.")

    query = sql.SQL("ALTER ROLE {} PASSWORD {}").format(
        sql.Identifier(username),
        sql.Literal(new_password),
    )
    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query)


def verify_database_connection(username: str, password: str) -> bool:
    try:
        with psycopg.connect(
            **DB_CONFIG,
            user=username,
            password=password,
            connect_timeout=5,
            row_factory=dict_row,
        ) as conn:
            with conn.cursor() as cursor:
                cursor.execute("SELECT 1")
                cursor.fetchone()
        return True
    except psycopg.Error:
        return False


def log_credential_access(application_name: str, access_status: str):
    query = """
        INSERT INTO public.credential_access_demo
        (application_name, access_status)
        VALUES (%s, %s)
    """

    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query, (application_name, access_status))


def get_access_logs():
    query = """
        SELECT id, application_name, access_status, accessed_at
        FROM public.credential_access_demo
        ORDER BY id DESC
    """

    with get_connection() as conn:
        with conn.cursor() as cursor:
            cursor.execute(query)
            return cursor.fetchall()