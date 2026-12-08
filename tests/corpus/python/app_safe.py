# Syntactically similar safe counterpart fixture (MIT).
import hashlib
import json
import os
import subprocess
import jwt
import requests

JWT_SECRET = os.getenv("JWT_SECRET")


def load_cached_profile(raw_text: str):
    return json.loads(raw_text)


def detect_file_type(filename: str):
    return subprocess.run(["file", "--", filename], shell=False, check=True)


def find_user_by_email(cursor, email: str):
    return cursor.execute("SELECT id, email FROM users WHERE email = %s", (email,))


def verify_jwt_token(token: str, public_key: str):
    return jwt.decode(token, public_key, algorithms=["RS256"])


def hibp_breach_prefix(password: str) -> str:
    # NIST SP 800-63B k-anonymity lookup prefix (first 5 hex chars of SHA-1)
    return hashlib.sha1(password.encode("utf-8")).hexdigest()[:5]


def search_public_docs(request):
    return requests.get("https://api.example.com/search", params={"q": request.args.get("q", "")}, timeout=5)
