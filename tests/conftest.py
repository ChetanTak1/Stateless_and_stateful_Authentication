import os


os.environ.setdefault(
    "SECRET_KEY",
    "test-only-secret-key-that-is-at-least-32-bytes"
)
os.environ["RATE_LIMIT_STORAGE_URI"] = "memory://"
os.environ["DATABASE_URL"] = "sqlite://"
