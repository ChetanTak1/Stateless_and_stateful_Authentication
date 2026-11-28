# Authentication API

## Security configuration

Local development uses in-memory rate-limit storage. For production, set
`APP_ENV=production` and configure `RATE_LIMIT_STORAGE_URI` to a shared Redis
instance, for example `redis://localhost:6379/0`. Production startup refuses
to use the per-process in-memory limiter.

Set `SECRET_KEY` to a private, randomly generated value of at least 32 bytes.
Do not commit `.env`; production secrets should come from the deployment
platform's secret manager.

The API limits registration to 5 requests per IP per hour and login to 5
requests per minute and 20 per hour. When running behind a reverse proxy,
configure the proxy and Uvicorn so `request.client.host` is the actual client
address; do not trust arbitrary client-supplied forwarding headers.

New accounts require usernames of 3-32 ASCII letters, digits, or underscores
and passwords of 12-128 characters. Logging out revokes the current access
token in the database; clients must sign in again after deployment because
tokens issued before revocation support was added do not contain a token ID.
All application instances must use the same persistent database for revocation
to apply across instances. `DATABASE_URL` can configure the database; the
default SQLite database is intended for local development.