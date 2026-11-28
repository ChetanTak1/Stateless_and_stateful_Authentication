import os
import secrets
import hmac
from pathlib import Path

from dotenv import load_dotenv

load_dotenv(Path(__file__).resolve().with_name(".env"))
import jwt

from datetime import datetime, timedelta, UTC
from pwdlib import PasswordHash
from fastapi import HTTPException, status

SECRET_KEY = os.getenv("SECRET_KEY")

if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is not configured")
if len(SECRET_KEY.encode("utf-8")) < 32:
    raise RuntimeError("SECRET_KEY must be at least 32 bytes long")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

password_hash = PasswordHash.recommended()


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def verify_password(
    plain_password: str,
    hashed_password: str
) -> bool:
    return password_hash.verify(plain_password, hashed_password)


def create_access_token(username: str):
    csrf_token = secrets.token_urlsafe(32)

    payload = {
        "sub": username,
        "jti": secrets.token_urlsafe(32),
        "csrf": csrf_token,
        "exp": datetime.now(UTC) + timedelta(
            minutes=ACCESS_TOKEN_EXPIRE_MINUTES
        )
    }

    token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token, csrf_token  #return both tokens


def decode_access_token(token: str):
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )
        if not isinstance(payload.get("jti"), str) or not payload["jti"]:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication token"
            )
        return payload
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token"
        )


def verify_csrf(
    payload: dict,
    csrf_cookie: str | None,
    csrf_header: str | None
):
    expected_token = payload.get("csrf")

    if not csrf_cookie or not csrf_header or not expected_token:
        raise HTTPException(
            status_code=403,
            detail="CSRF validation failed"
        )

    if not (
        hmac.compare_digest(csrf_cookie, expected_token)
        and hmac.compare_digest(csrf_header, expected_token)
    ):
        raise HTTPException(
            status_code=403,
            detail="CSRF validation failed"
        )