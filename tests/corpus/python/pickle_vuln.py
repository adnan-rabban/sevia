# Intentionally vulnerable evaluation fixture (MIT). Never deploy.
import pickle


def load_cached_profile(raw_blob: bytes):
    return pickle.loads(raw_blob)
