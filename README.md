<div align="center">

# Dynodoc Engine

**Open-source Rust core for semantic document version control, hash-chained history, signed receipts, and read-only AI agent MCP.**

[![CI](https://github.com/Vernesystems/dynodoc-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/Vernesystems/dynodoc-engine/actions/workflows/ci.yml)
[![Platforms](https://github.com/Vernesystems/dynodoc-engine/actions/workflows/platforms.yml/badge.svg)](https://github.com/Vernesystems/dynodoc-engine/actions/workflows/platforms.yml)
[![Tag](https://img.shields.io/badge/tag-engine--v0.3.0-1d56a8)](https://github.com/Vernesystems/dynodoc-engine/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-106938.svg)](LICENSE)

[Website](https://dynodoc.online) · [Dynodoc CLI & TUI](https://github.com/Vernesystems/dynodoc-cli) · [Changelog](CHANGELOG.md) · [Architecture](docs/ARCHITECTURE.md)

</div>

---

## Overview

This MIT repository is the open-source core of **Dynodoc**, built by **Verne Ltd.** (Dhaka, Bangladesh). It provides the Rust crates, PostgreSQL HTTP service adapter, local SQLite project repositories, MCP protocol server, WebAssembly pure core, and `engine-admin` operator CLI.

The hosted workspace UI, website, and editor connectors live in separate private repositories. The user-facing `dynodoc` CLI and built-in Paper & Ink interactive Terminal UI live in [Vernesystems/dynodoc-cli](https://github.com/Vernesystems/dynodoc-cli).

## Current State (`engine-v0.3.0` · December 2026)

- **`engine-v0.3.0`:** Adds per-project **revision vectors** (`GET /projects/{id}/revision`) and an authenticated **SSE change feed** (`GET /projects/{id}/stream`) for real-time desktop, web, and connector sync alongside PostgreSQL migrations through schema `146` (live on `app.dynodoc.online` with production receipt authority enabled).
- **Implemented capabilities:** Typed chunked shared checkpoints, durable SQLite local project repositories with Ed25519-signed multi-file commits, protected `main` CAS/review with atomic server-signed ref receipts and authority rotation, selected-history sync, agent sessions & project memory, ledger mode, history horizons with transparency witness, E2EE projects & escrow, and a pure-Rust WebAssembly build (`engine-wasm`).
- **Boundaries:** Does not implement the Git wire protocol and no `crates.io` package is published yet. Physical object packing, external integrity witnesses, and large-file service acceptance remain open. See [CHANGELOG.md](CHANGELOG.md), [docs/CAPABILITIES.md](docs/CAPABILITIES.md), and [docs/ROADMAP-ACCEPTANCE.md](docs/ROADMAP-ACCEPTANCE.md).

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `engine-shared` | Stable ULIDs, typed semantic events, row types, and rich-text patch schema |
| `engine-core` | Append/replay/validation, typed shared checkpoints, local SQLite project history, merge, historical diff, signed receipts & client pins |
| `engine-agent` | Agent protocol: refs, hashes, compact text, outline/read/find/diff, and propose compiler |
| `engine-mcp` | Model Context Protocol server; read-only by default, proposals require human review |
| `engine-api` | Axum HTTP/SSE service adapter, revision vector & change feed, auth, and `dynodoc-witness` transparency witness |
| `engine-admin` | Server & database operator CLI (`migrate`, `grant-runtime`, `install-ref-authority`, `auth`, `kms`, `verify`, `snapshot`, `openapi`) |
| `engine-wasm` | Pure engine (hashing, fold, operations, merge) compiled for WebAssembly hosts |

## Local Development

Requires Rust (pinned via `rust-toolchain.toml`), [Task](https://taskfile.dev/), and Docker (only for PostgreSQL-backed API runs and integration tests).

```sh
# Local API + PostgreSQL (127.0.0.1:5548 -> API on 127.0.0.1:8080)
task dev:init      # Generate .env/.env.migrate, start Postgres, bootstrap dynodoc_runtime, migrate & grant
task run           # Start engine-api (GET /healthz); never runs migrations
task test:local    # Full workspace tests against local Compose Postgres
task db:upgrade    # After git pull: migrate + grant-runtime + check

# Pure Rust & operator parser unit tests (no Docker required)
task test:unit
task lint
task openapi
```

> **Credential separation:** `.env` holds only the restricted `dynodoc_runtime` role, `.env.migrate` holds `MIGRATION_DATABASE_URL`, and `task test:local` uses an isolated test-owner URL. Never pass `MIGRATION_DATABASE_URL` to `engine-api`.

## Documentation

[Local Development](docs/LOCAL-DEVELOPMENT.md) · [Database Privileges](docs/DATABASE-PRIVILEGES.md) · [Capabilities](docs/CAPABILITIES.md) · [Architecture](docs/ARCHITECTURE.md) · [API & Auth](docs/API.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md)

## License

MIT — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
