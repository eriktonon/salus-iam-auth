---
title: "Container hardening, preflight and Dockerfile"
slug: "hardening-container-preflight-e-dockerfile"
sidebar_position: 4
category: "operacao-e-deploy"
order: 4
version: "1.1.0"
---

# Container hardening, preflight and Dockerfile

The runtime image runs as UID/GID `10001` (`sovereign`), with a read-only rootfs in Compose and `cap_drop: ALL`. The [Dockerfile](../../../Dockerfile) builds two targets: `iam-server` (default) and `iam-worker`. [deploy/preflight-check.sh](../../../deploy/preflight-check.sh) blocks start when RAM, ports, `.env` or TLS fail.

Orchestration limits (Kubernetes, systemd, HA) are on the [roadmap](roadmap-limites-e-features.md).

## What the Dockerfile does

Multi-stage build:

1. Builder `rust:1.100.1-slim-bookworm` compiles `iam-server` and `iam-worker` with `CARGO_LOCKED=1` when `Cargo.lock` exists.
2. ELF flags: Full RELRO, `BIND_NOW`, non-executable stack. The build fails if `readelf` does not confirm them.
3. Runtime `debian:bookworm-20261218-slim` runs `apt-get dist-upgrade -y` and installs `ca-certificates`, `curl` and `tini`. The build fails if `psql` or `gcc` exist in the image.
4. Strips SUID/SGID bits. Creates user `sovereign` UID `10001`, home `/nonexistent`, shell `nologin`.
5. `iam-server` copies migrations to `/app/migrations` and marks the directory non-writable.
6. `ENTRYPOINT` is `tini` plus the binary. `USER 10001:10001`.

```bash
docker build --target iam-server -t salus-iam-auth/iam-server:1.1.0 .
docker build --target iam-worker -t salus-iam-auth/iam-worker:1.1.0 .
```

The `iam-server` image healthcheck queries `/health` over HTTP or HTTPS according to `IAM_TLS_ENABLED` and requires `pqc_kat_verified`. The `iam-worker` image healthcheck tries `/health` on the internal port; if the port is not listening, it falls back to process presence.

## What Compose applies

| Control | `iam-server` | `iam-worker` | `sovereign-iam-db` |
| :--- | :--- | :--- | :--- |
| `user` | `10001:10001` | `10001:10001` | official image |
| `read_only` | `true` | `true` | image rootfs; data on the volume |
| `tmpfs` | `/tmp` 64m `noexec,nosuid` | same | `/tmp` and `/run/postgresql` |
| `cap_drop` | `ALL` | `ALL` | `ALL` plus minimal Postgres caps |
| `no-new-privileges` | yes | yes | yes |
| Host ports | `:8460`, `:8461`, `127.0.0.1:8462` | none | `127.0.0.1:8469` |
| Memory | `768M` | `256M` | `1024M` |

Fail-closed Compose secrets (`${VAR:?}`):

- `POSTGRES_PASSWORD`
- `IAM_VAULT_TOKEN`
- `IAM_PQC_MASTER_SEED_HEX`
- `IAM_BOOTSTRAP_SETUP_TOKEN`
- `IAM_BOT_DEFENSE_HMAC_SECRET`

If any is empty, `docker compose` aborts before creating a container.

```bash
docker compose --env-file .env config -q
```

Compose does not mount TLS certificates. See [PQC TLS, preflight and probes](tls-pqc-preflight-e-probes.md).

## Preflight before `up`

```bash
./deploy/preflight-check.sh
./deploy/preflight-check.sh --upgrade
./deploy/preflight-check.sh --env-file .env
```

The script reads `/proc/meminfo`, scans `:8460..8469`, audits `CHANGE_ME_*` and, with TLS on, requires a readable certificate and key with validity `>= 7` days (`604800` s).

| Code | Constant | Action |
| :--- | :--- | :--- |
| `0` | PASS | Continue to `docker compose up` |
| `71` | `EXIT_INSUFFICIENT_RAM` | Free RAM, configure swap, or lower the lab floor via `MIN_AVAILABLE_RAM_MIB` / `MIN_ZEROSWAP_TOTAL_RAM_MIB` |
| `72` | `EXIT_PORT_CONFLICT` | Free the port, or pass `--upgrade` if the same stack already listens |
| `73` | `EXIT_ENV_UNSAFE` | Replace every `CHANGE_ME_*` |
| `74` | `EXIT_TLS_INVALID` | Fix certificate path, permission or validity |

Template dry-run (local CI, not production):

```bash
MIN_AVAILABLE_RAM_MIB=512 MIN_ZEROSWAP_TOTAL_RAM_MIB=1024 \
  ./deploy/preflight-check.sh --env-file .env.example --validate-template --upgrade
```

## Check after `up`

```bash
docker compose ps
docker inspect sovereign_iam_server --format '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}'
docker inspect sovereign_iam_worker --format '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}'
docker compose exec iam-server id
curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified}'
```

`docker compose exec iam-server id` should show `uid=10001(sovereign)`. A write outside `/tmp` on the read-only rootfs fails.

## What this guide does not cover

systemd units, Kubernetes manifests and HA replicas are not in the repository. Multi-host operation stays on the roadmap.
