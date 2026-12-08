# Intentionally vulnerable evaluation fixture (MIT). Never deploy.
import os


def convert_image(filename: str):
    return os.system(f"convert {filename} out.png")
