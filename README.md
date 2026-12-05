# linzer-examples-ffapp-bl

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Hexagonal Business Logic, PostgreSQL Persistence & Workers Service for **Linzer Examples Full Featured Application** (**Linzer Hub**).

Orchestrated by [`linzer-examples-ffapp`](https://github.com/orlinzer/linzer-examples-ffapp) — see the [Usage & Getting Started Guide](https://github.com/orlinzer/linzer-examples-ffapp/blob/dev/docs/usage/README.md).

---

## Architecture (`ADR-004` & `ADR-007`)

- **Internal Network Only:** Listens on port `4100` inside `ffapp_internal` (`internal: true`); never exposed publicly or directly to the host in Docker Compose.
- **Hexagonal Boundaries:** Enforced by `.dependency-cruiser.cjs` — pure TypeScript domain logic (`src/domain/`) and 11 infrastructure port interfaces (`src/ports/`) stay independent of Drizzle/pg, NestJS, Redis, and MinIO adapters (`src/adapters/`).
- **Least-Privilege DB Access:** Admin migrations (`DATABASE_ADMIN_URL`) manage schema creation (`drizzle/migrations/0001_stage1_init.sql`), while runtime queries run over PgBouncer (`DATABASE_URL`) as `ffapp_app`.

### Internal HTTP Endpoints (`X-Internal-Token` Protected on Business Routes)

- `GET /internal/v1/healthz` — Process liveness probe
- `GET /internal/v1/readyz` — Checks PostgreSQL + Redis connectivity
- `GET /internal/v1/meta` — Live architecture & seeded persona/workspace counts
- `GET /internal/v1/config` — Public feature flags, min client versions & active legal versions

---

## Prerequisites & Local Run

- **Node.js `24` LTS** & **npm**
- Running **PostgreSQL 17**, **PgBouncer**, **Redis 7.4**, and **MinIO** (e.g. `docker compose up -d --wait postgres pgbouncer redis minio` from root `linzer-examples-ffapp`)

```sh
npm ci

export DATABASE_URL="postgres://ffapp_app:ffapp_app_dev_secret@127.0.0.1:6432/ffapp"
export DATABASE_ADMIN_URL="postgres://ffapp:ffapp_dev_secret@127.0.0.1:5432/ffapp"
export REDIS_URL="redis://127.0.0.1:6379"
export MINIO_ENDPOINT="http://127.0.0.1:9000"
export MINIO_ACCESS_KEY="minioadmin"
export MINIO_SECRET_KEY="minioadmin_dev_secret"
export INTERNAL_SERVICE_TOKEN="linzer-ffapp-internal-dev-token-change-me"

# Apply SQL migrations & idempotent 6-persona seed
npm run migrate
npm run seed

# Build and start service on 127.0.0.1:4100
npm run build
npm start
```

### Verification

```sh
npm run verify   # Runs build + typecheck + depcruise boundary check + Vitest
```

---

## License

This repository is licensed under the [MIT License](./LICENSE).
