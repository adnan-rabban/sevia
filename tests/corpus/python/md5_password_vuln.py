# Intentionally vulnerable evaluation fixture (MIT). Never deploy.
import hashlib


def hash_legacy_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()
