# Intentionally vulnerable evaluation fixture (MIT). Never deploy.
import os

JWT_SECRET = os.getenv("JWT_SECRET", "demo-insecure-py-fallback-value")
