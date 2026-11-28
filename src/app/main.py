import os

import time
from typing import Annotated

from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Response,
    Request,
    Cookie,
    Header,
    status
)

from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import delete, select
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from app.database import Base, engine, get_db
from app.models import RevokedToken, User
from app.schemas import LoginRequest, UserCreate, UserResponse
from app.auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    verify_csrf,
    ACCESS_TOKEN_EXPIRE_MINUTES
)

app = FastAPI()

RATE_LIMIT_STORAGE_URI = os.getenv(
    "RATE_LIMIT_STORAGE_URI",
    "memory://"
)

if (
    os.getenv("APP_ENV", "development").lower() == "production"
    and RATE_LIMIT_STORAGE_URI == "memory://"
):
    raise RuntimeError(
        "RATE_LIMIT_STORAGE_URI must use shared storage in production"
    )

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=RATE_LIMIT_STORAGE_URI
)

app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)

FRONTEND_ORIGINS = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]

COOKIE_SECURE = os.getenv(
    "COOKIE_SECURE", "false"
).lower() == "true"

Base.metadata.create_all(bind=engine)

app.add_middleware(
    CORSMiddleware,
    allow_origins=FRONTEND_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-CSRF-Token"]
)


# Database dependency
DBSession = Annotated[Session, Depends(get_db)]


# Validate request origin
async def verify_origin(request: Request):
    origin = request.headers.get("origin")

    if origin not in FRONTEND_ORIGINS:
        raise HTTPException(
            status_code=403,
            detail="Untrusted request origin"
        )


# Register user
@app.post("/register", response_model=UserResponse)
@limiter.limit("5/hour")
def register_user(
    request: Request,
    user_data: UserCreate,
    db: DBSession,
    _: Annotated[None, Depends(verify_origin)]
):
    existing_user = db.scalar(
        select(User).where(
            (User.username == user_data.username)
            | (User.email == user_data.email)
        )
    )

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Username or email already exists"
        )

    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(user_data.password)
    )

    db.add(user)
    db.commit()
    db.refresh(user)

    return user


# Login
@app.post("/login")
@limiter.limit("5/minute")
@limiter.limit("20/hour")
def login(
    request: Request,
    response: Response,
    user_data: LoginRequest,
    db: DBSession,
    _: Annotated[None, Depends(verify_origin)]
):
    user = db.scalar(
        select(User).where(
            User.username == user_data.username
        )
    )

    if not user or not verify_password(
        user_data.password,
        user.hashed_password
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect username or password"
        )

    if not user.is_active:
        raise HTTPException(
            status_code=403,
            detail="Inactive user"
        )

    access_token, csrf_token = create_access_token(user.username)

    response.set_cookie(
        key="access_token",
        value=access_token,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/"
    )

    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        path="/"
    )

    return {"message": "Login successful"}


# Authenticate user using HTTP-only cookie
async def get_current_user(
    access_token: Annotated[
        str | None,
        Cookie()
    ] = None,
    db: Session = Depends(get_db)
):
    if not access_token:
        raise HTTPException(
            status_code=401,
            detail="Not authenticated"
        )

    payload = decode_access_token(access_token)

    username = payload.get("sub")

    if not username:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )

    jti = payload["jti"]
    if db.scalar(
        select(RevokedToken.jti).where(RevokedToken.jti == jti)
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked authentication token"
        )

    user = db.scalar(
        select(User).where(User.username == username)
    )

    if not user or not user.is_active:
        raise HTTPException(
            status_code=401,
            detail="User not found or inactive"
        )

    return user


# CSRF-protected authentication dependency
async def get_authenticated_user(
    request: Request,
    current_user: Annotated[
        User,
        Depends(get_current_user)
    ],
    access_token: Annotated[
        str | None,
        Cookie()
    ] = None,
    csrf_cookie: Annotated[
        str | None,
        Cookie(alias="csrf_token")
    ] = None,
    csrf_header: Annotated[
        str | None,
        Header(alias="X-CSRF-Token")
    ] = None
):
    
    await verify_origin(request)

    payload = decode_access_token(access_token)

    verify_csrf(
        payload,
        csrf_cookie,
        csrf_header
    )

    return current_user


# Read logged-in user
@app.get("/users/me", response_model=UserResponse)
async def read_current_user(
    current_user: Annotated[
        User,
        Depends(get_current_user)
    ]
):
    return current_user


# Example state-changing endpoint
@app.post("/users/update")
async def update_user(
    current_user: Annotated[
        User,
        Depends(get_authenticated_user)
    ]
):
    return {
        "message": "CSRF validation successful",
        "username": current_user.username
    }


# Logout
@app.post("/logout")
async def logout(
    response: Response,
    db: DBSession,
    access_token: Annotated[str, Cookie()],
    _: Annotated[
        User,
        Depends(get_authenticated_user)
    ]
):
    payload = decode_access_token(access_token)
    db.execute(
        delete(RevokedToken).where(
            RevokedToken.expires_at <= int(time.time())
        )
    )
    db.add(
        RevokedToken(
            jti=payload["jti"],
            expires_at=int(payload["exp"])
        )
    )
    db.commit()

    response.delete_cookie(
        key="access_token",
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax"
    )

    response.delete_cookie(
        key="csrf_token",
        path="/",
        httponly=False,
        secure=COOKIE_SECURE,
        samesite="lax"
    )

    return {"message": "Logged out"}