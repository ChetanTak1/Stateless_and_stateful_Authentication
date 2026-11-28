# Authentication API Architecture

This document describes the current implementation in `src/app/`, including
the request paths, authentication state, and security controls. It is an
implementation guide, not a claim that the service is production-ready without
the deployment settings described below.

## Components

| Component | Responsibility |
| --- | --- |
| `src/app/main.py` | FastAPI routes, CORS, origin checks, rate limits, authentication dependencies, and cookie handling |
| `src/app/auth.py` | Password hashing, JWT creation/validation, and CSRF token comparison |
| `src/app/schemas.py` | Request validation and response field allowlists |
| `src/app/models.py` | SQLAlchemy `User` and `RevokedToken` tables |
| `src/app/database.py` | Database engine, sessions, and request-scoped database dependency |

## Startup and configuration

At startup the application creates tables declared in SQLAlchemy metadata using
`Base.metadata.create_all()`. This creates new tables such as `revoked_tokens`,
but does not update existing table schemas; use a migration system if the
schema later changes.

Configuration is read from environment variables, with dotenv loading used by
the application:

| Variable | Purpose | Current behavior |
| --- | --- | --- |
| `SECRET_KEY` | Signs and verifies access JWTs | Required; startup fails if absent or shorter than 32 bytes |
| `APP_ENV` | Selects production rate-limit requirements | Defaults to development |
| `RATE_LIMIT_STORAGE_URI` | SlowAPI counter storage | Defaults to per-process `memory://`; production rejects this default and requires shared storage, typically Redis |
| `COOKIE_SECURE` | Enables the `Secure` cookie attribute | Defaults to `false`; set to `true` when serving over HTTPS |
| `DATABASE_URL` | SQLAlchemy connection string | Defaults to local `sqlite:///./auth.db` |

`FRONTEND_ORIGINS` is currently a hard-coded list of local development origins
in `main.py`. Replace it with the exact deployed frontend origins before
deployment. CORS allows credentials and does not use a wildcard origin.

For multi-instance deployment, all app instances must use the same persistent
database for token revocation to be shared, and the same Redis-backed rate
limit store for rate limits to be shared.

## Registration flow

`POST /register`:

1. The endpoint is rate-limited to 5 requests per client IP per hour.
2. `UserCreate` validates the request:
   - Username: 3–32 ASCII letters, digits, or underscores.
   - Email: valid email format.
   - Password: 12–128 characters.
3. `verify_origin` rejects requests whose `Origin` is not in the configured
   frontend origin list.
4. The database is checked for an existing username or email.
5. The password is hashed using `pwdlib`'s recommended password hasher. Only
   the hash is persisted in `users.hashed_password`.
6. The response is serialized through `UserResponse`, which excludes the
   password hash.

The database has unique constraints on username and email in addition to the
application-level duplicate check.

## Login and access-token flow

`POST /login`:

1. The endpoint is limited to 5 requests per minute and 20 per hour per client
   IP.
2. `LoginRequest` validates username format and limits passwords to 1–128
   characters. The shorter minimum permits existing accounts to authenticate;
   new registrations enforce the 12-character minimum.
3. `verify_origin` checks the request origin.
4. The user is looked up by username. A missing user and an incorrect password
   receive the same `401` response. Inactive users are rejected.
5. The password hash is verified.
6. A signed HS256 JWT is created with:
   - `sub`: username
   - `jti`: unique token identifier, used for revocation
   - `csrf`: random CSRF token
   - `exp`: expiration 30 minutes after issuance
7. The response sets two cookies, each with a 30-minute `Max-Age` and
   `SameSite=Lax`:
   - `access_token`: `HttpOnly`; JavaScript cannot read it.
   - `csrf_token`: readable by the frontend so it can copy the value into the
     `X-CSRF-Token` header for protected state-changing requests.
   - Both cookies use the `Secure` attribute only when `COOKIE_SECURE=true`.

The access token is not returned in the JSON body.

## Authenticated requests

`GET /users/me` uses `get_current_user`:

1. Reads `access_token` from the cookie; a missing cookie returns `401`.
2. Verifies the JWT signature with the configured secret, restricts decoding
   to HS256, checks expiration, and requires a non-empty `jti`.
3. Checks `revoked_tokens` for that `jti`; revoked tokens return `401`.
4. Loads the user and rejects missing or inactive accounts.

State-changing authenticated routes use `get_authenticated_user`, which also:

1. Requires an allowed `Origin`.
2. Reads the CSRF value from the JWT.
3. Requires both the `csrf_token` cookie and `X-CSRF-Token` request header to
   match that value, using constant-time comparisons.

The current state-changing authenticated routes are `POST /users/update` and
`POST /logout`. Registration and login require the origin check but do not use
the authenticated CSRF dependency.

## Logout and token revocation

`POST /logout` requires a valid authenticated request, including the origin and
CSRF checks. It then:

1. Deletes expired entries from `revoked_tokens`.
2. Stores the current token's `jti` and expiration timestamp.
3. Commits the revocation to the database.
4. Deletes both authentication cookies from the response.

Every later authenticated request checks the revocation table, so a copied
access token is rejected even if its JWT expiration has not yet passed. The
revocation applies across app instances only when they use the same database.
Tokens issued before `jti` validation was added are rejected and require users
to sign in again.

## Data model and request sessions

- `users` stores a unique username, unique email, password hash, and active
  status. It does not store plaintext passwords.
- `revoked_tokens` stores a token ID and its expiration timestamp. Expired
  entries are cleaned during logout requests.
- `get_db` creates a SQLAlchemy session for a request and closes it afterward.
- SQLite is the local default. Configure `DATABASE_URL` to use a shared
  persistent database when deploying multiple instances.

## Rate-limit behavior and proxy note

SlowAPI uses `request.client.host` as the rate-limit key. Local development
uses in-memory counters, which are neither shared between workers nor retained
across restarts. When `APP_ENV=production`, the app refuses to start with the
in-memory default; configure `RATE_LIMIT_STORAGE_URI` with shared Redis storage.

Behind a reverse proxy, ensure the proxy and Uvicorn are configured to provide
the correct client address. Do not trust arbitrary client-provided forwarding
headers, or clients may be able to evade IP-based limits.

## Deployment and remaining considerations

- Use a private, randomly generated `SECRET_KEY` of at least 32 bytes. Do not
  commit `.env`; use the deployment platform's secret manager in production.
- Set `COOKIE_SECURE=true` when serving over HTTPS.
- Replace the local-only `FRONTEND_ORIGINS` entries with the exact production
  frontend origins. Do not use wildcard origins with credentialed CORS.
- Configure shared Redis rate-limit storage and a shared persistent database
  when running more than one app instance.
- Rate limits are IP-based; they do not provide per-account throttling.
- Registration currently activates accounts immediately and does not include
  email verification, password reset, or account recovery flows.
- Access tokens are revoked individually on logout. There is no refresh-token
  flow or administrative revoke-all-sessions feature.
