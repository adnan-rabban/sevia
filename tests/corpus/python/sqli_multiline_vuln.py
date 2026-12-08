# Intentionally vulnerable evaluation fixture (MIT). Never deploy.


def find_user_by_email(cursor, email: str):
    query = (
        "SELECT id, email FROM users "
        f"WHERE email = '{email}'"
    )
    return cursor.execute(query)
