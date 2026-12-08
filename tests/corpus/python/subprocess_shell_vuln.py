# Intentionally vulnerable evaluation fixture (MIT). Never deploy.
import subprocess


def detect_file_type(filename: str):
    return subprocess.run(f"file {filename}", shell=True, check=False)
