import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth import hash_password
from app.database import Base, get_db
from app.main import FRONTEND_ORIGINS, app, limiter
from app.models import User
from app.schemas import UserCreate


@pytest.fixture
def client_and_session_factory():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool
    )
    Base.metadata.create_all(bind=engine)
    test_session = sessionmaker(bind=engine)

    def override_get_db():
        db = test_session()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    limiter.reset()
    with TestClient(app, client=("198.51.100.10", 12345)) as test_client:
        yield test_client, test_session
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def test_registration_schema_rejects_invalid_username_and_password():
    with pytest.raises(ValueError):
        UserCreate(
            username="bad name",
            email="user@example.com",
            password="long-enough-password"
        )

    with pytest.raises(ValueError):
        UserCreate(
            username="valid_user",
            email="user@example.com",
            password="short"
        )

    UserCreate(
        username="valid_user_1",
        email="user@example.com",
        password="a-long-valid-password"
    )


def test_rate_limit_blocks_repeated_login_attempts(client_and_session_factory):
    client, _ = client_and_session_factory
    headers = {"Origin": FRONTEND_ORIGINS[0]}
    payload = {"username": "missing_user", "password": "no-such-password"}

    for _ in range(5):
        response = client.post("/login", json=payload, headers=headers)
        assert response.status_code == 401

    response = client.post("/login", json=payload, headers=headers)
    assert response.status_code == 429


def test_logout_revokes_the_access_token(client_and_session_factory):
    client, test_session = client_and_session_factory
    with test_session() as db:
        db.add(
            User(
                username="valid_user",
                email="user@example.com",
                hashed_password=hash_password("a-long-valid-password")
            )
        )
        db.commit()

    headers = {"Origin": FRONTEND_ORIGINS[0]}
    login_response = client.post(
        "/login",
        json={
            "username": "valid_user",
            "password": "a-long-valid-password"
        },
        headers=headers
    )
    assert login_response.status_code == 200
    access_token = client.cookies["access_token"]
    csrf_token = client.cookies["csrf_token"]

    logout_response = client.post(
        "/logout",
        headers={
            **headers,
            "X-CSRF-Token": csrf_token
        }
    )
    assert logout_response.status_code == 200

    client.cookies.set("access_token", access_token)
    me_response = client.get("/users/me")
    assert me_response.status_code == 401
