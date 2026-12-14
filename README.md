# Multi-tenant User Management API

A Go and PostgreSQL REST service for tenant management, users and memberships, tenant-local roles, resource/action RBAC, JWT authentication, and audit history.

## Run locally

Requirements: Go 1.22+, Docker Compose.

```sh
cp .env.example .env
# Replace the development-only secrets in .env before use.
docker compose up --build
```

The API listens on `http://localhost:8080`; PostgreSQL is exposed on port 5432. SQL migrations and the base permission catalog are applied at startup. To run without containers, create a PostgreSQL database and set `DATABASE_URL`, `JWT_SECRET` (at least 32 characters), and `PLATFORM_ADMIN_KEY` (at least 24 characters), then run:

```sh
go run ./cmd/api
```

If another PostgreSQL server already uses host port 5432, start Compose with `POSTGRES_PORT=5433 docker compose up --build -d`; the API connects to the database over the Compose network.

Configure optional `HTTP_ADDRESS`, `DATABASE_MAX_CONNS`, `ACCESS_TOKEN_TTL`, and `REFRESH_TOKEN_TTL` environment variables. Durations use Go duration syntax (for example `15m` and `720h`). Never use the example secrets outside local development.

Compose reads `POSTGRES_USER`, `POSTGRES_DATABASE`, and `POSTGRES_PASSWORD` from `.env`; the example file sets these to local development values.

## Tern CLI

The project is initialized for Tern. Install a Go 1.22-compatible release, then ensure Go's bin directory is on `PATH`:

```sh
go install github.com/jackc/tern/v2@v2.2.3
export PATH="$(go env GOPATH)/bin:$PATH"
tern version
```

`tern.conf` is configured for a local PostgreSQL connection. Tern does not load `.env` files, so export `POSTGRES_USER`, `POSTGRES_DATABASE`, `POSTGRES_PASSWORD`, and optionally `POSTGRES_PORT` in the shell before using Tern. The password is read from the environment and is not stored in the config. The default port is 5432; set `POSTGRES_PORT=5433` when Compose uses that host port.

The project was initialized with `tern init`; that command is intentionally non-repeatable when `tern.conf` already exists. Create additional migrations with:

```sh
tern new describe_change --migrations tern_migrations
```

The API continues to apply its embedded migrations from `internal/migrate` at startup. Tern's migration history is separate (`public.tern_schema_version`), so review and test Tern migrations against a dedicated database before applying them; Tern migrations are not applied by the API.

## Bootstrap and authentication

Create a tenant and its initial owner using the platform bootstrap key:

```sh
curl -X POST http://localhost:8080/api/v1/tenants \
  -H "X-Platform-Admin-Key: $PLATFORM_ADMIN_KEY" \
  -H "Content-Type: application/json" \
  -d '{"name":"Acme","code":"acme","owner_email":"owner@example.com","owner_password":"correct-horse-battery-staple","owner_name":"Tenant Owner"}'
```

Login to receive a tenant-scoped access token and a one-time refresh token:

```sh
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email":"owner@example.com","password":"correct-horse-battery-staple","tenant_code":"acme"}'
```

Pass `Authorization: Bearer <access_token>` to protected endpoints. Refresh via `POST /api/v1/auth/refresh` with `{"refresh_token":"..."}`; each successful refresh invalidates the submitted refresh token. Passwords must be 12-72 bytes. Email identities are global; adding an existing identity to another tenant retains its original password and creates a tenant-specific membership.

## API

OpenAPI 3.0 documentation: [docs/openapi.yaml](docs/openapi.yaml). Error objects consistently use `{"error":{"code":"...","message":"..."}}`. Protected routes return 401 for missing/invalid/inactive credentials, 403 for denied permissions, and 404 for missing or cross-tenant resource IDs.

| Method | Path | Permission / purpose |
|---|---|---|
| POST | `/api/v1/tenants` | Platform key; create tenant and owner |
| PATCH | `/api/v1/tenants/{id}` | Platform key; manage tenant name, code, and active/suspended status |
| POST | `/api/v1/auth/login` | Public tenant-scoped login |
| POST | `/api/v1/auth/refresh` | Public one-time refresh |
| GET, PATCH | `/api/v1/tenant` | `tenant:read`, `tenant:manage`; tenant owner can update name and code |
| GET, POST | `/api/v1/users` | `user:read`, `user:create`; list supports prefix `q`, `limit`, `offset` |
| PATCH, DELETE | `/api/v1/users/{id}` | `user:update`, `user:delete` (soft-delete membership) |
| GET, POST | `/api/v1/roles` | `role:read`, `role:create` |
| PUT, DELETE | `/api/v1/roles/{roleID}/users/{userID}` | `role:assign` |
| GET | `/api/v1/permissions` | `permission:read` |
| PUT, DELETE | `/api/v1/roles/{roleID}/permissions` | `permission:grant` |
| GET | `/api/v1/audit-logs` | `audit:read` |

Provisioning grants the initial owner all seeded permissions. Thereafter role grants and assignments are tenant-scoped. The seeded catalog is in `internal/migrate/002_seed.sql`.

## Development and tests

```sh
go test ./...
```

PostgreSQL-backed isolation test is opt-in. Point `TEST_DATABASE_URL` at a dedicated test database; the test creates and removes a uniquely named schema:

```sh
TEST_DATABASE_URL='postgres://user:pass@localhost:5432/testdb?sslmode=disable' go test ./internal/httpapi -run Integration
```

See [docs/design.md](docs/design.md) for architecture, isolation, RBAC/token design, trade-offs, and next steps, and [docs/er-diagram.md](docs/er-diagram.md) for the ER diagram.
