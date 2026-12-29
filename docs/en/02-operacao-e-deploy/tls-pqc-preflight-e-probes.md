---
title: "PQC TLS, preflight and probes"
slug: "tls-pqc-preflight-e-probes"
sidebar_position: 2
category: "operacao-e-deploy"
order: 2
version: "1.1.0"
---

# PQC TLS, preflight and probes

TLS 1.3 with group `X25519MLKEM768` is implemented in `crates/kernel-pqc` (`rustls` + `aws-lc-rs`). Open packaging limits (TLS default off in local templates and `docker-compose.yml` shipping without a default `./certs` volume) are listed on the [roadmap](roadmap-limites-e-features.md).

## Template state

`.env.example` sets `IAM_TLS_ENABLED=false`. With the flag false, `IamServerConfig::effective_tls_paths()` returns `(None, None)` and `iam-server` serves HTTP on `:8460` and `:8461`. Compose healthcheck uses `http://127.0.0.1:8460/health`.

Test `e2e_security_kek_proxy_headers` covers `IAM_TLS_ENABLED=false` with a missing certificate path: the process ignores the path and starts.

Current local-template instances do not negotiate TLS. An HTTPS client against `:8460` fails with `wrong version number`.

`:8462` (`/metrics`, `/health`, `/ready` on loopback) always starts as HTTP through `axum::serve`, even when TLS is on for `:8460`/`:8461`.

`IAM_TLS_HYBRID_GROUP` and `IAM_TLS_MIN_VERSION` serve as declarative preflight guards validated by `deploy/preflight-check.sh` (`rustls` enforces TLS 1.3 and prioritizes `X25519MLKEM768` in code).

## When PQC TLS is in operation

PQC TLS is supported when `IAM_TLS_ENABLED=true` and the files at `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` exist and are readable inside the process. Without the flag, certificate paths are ignored.

```bash
mkdir -p ./certs
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -days 365 -nodes \
  -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -keyout ./certs/iam-server.key \
  -out ./certs/iam-server.crt
chmod 0400 ./certs/iam-server.key
```

Current [docker-compose.yml](../../../docker-compose.yml) declares no certificate volume on `iam-server`. Default paths point at `/etc/sovereign-iam/certs/` inside the container. Without a bind mount, `IAM_TLS_ENABLED=true` will not see host files. Add the mount before turning TLS on:

```yaml
    volumes:
      - ./certs:/etc/sovereign-iam/certs:ro
```

Point `IAM_TLS_CERT_PATH` and `IAM_TLS_KEY_PATH` at the mounted files. Run preflight. With TLS on, an unreadable certificate or validity under 7 days exits `74`.

Probe with TLS:

```bash
curl -fsS --cacert ./certs/iam-server.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/health | jq .
```

Handshake:

```bash
openssl s_client -connect 127.0.0.1:8460 -tls1_3 -servername localhost </dev/null
```

When TLS or an `https://` `IAM_ISSUER_BASE_URL` is active, the Phantom cookie (`SameSite=Lax`) carries `; Secure`. On plain local HTTP (`IAM_TLS_ENABLED=false` and `http://127.0.0.1:8460`), `cookie_secure()` omits `Secure` automatically for local quickstart testing.

## Preflight

```bash
./deploy/preflight-check.sh
./deploy/preflight-check.sh --upgrade
MIN_AVAILABLE_RAM_MIB=512 MIN_ZEROSWAP_TOTAL_RAM_MIB=1024 \
  ./deploy/preflight-check.sh --env-file .env.example --validate-template --upgrade
```

| Code | Gate |
| :--- | :--- |
| `0` | RAM, ports, `.env` and TLS (if on) ok |
| `64` | Invalid argument |
| `71` | Insufficient RAM or undersized zero-swap host |
| `72` | Port `:8460..8469` busy |
| `73` | Leftover `CHANGE_ME_*` |
| `74` | TLS on and certificate invalid or expiring in under 7 days |

`--upgrade` accepts ports already bound by the same stack. `--validate-template` allows `CHANGE_ME_*` for CI dry-run.

Preflight reads `IAM_TLS_CERT_PATH` from the host `.env`. That path must be readable on the host. The process inside the container reads the mounted path.

## Probes

Public `GET /health` returns `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified` and `active_suites`. Failed KAT becomes `503`.

Announced `active_suites`: `X25519+ML-KEM-768+AES-256-GCM`, `X-Wing-Draft11+AES-256-GCM`, `Ed25519+ML-DSA-65`, `MLDSA65-Ed25519-SHA512`, `SLH-DSA-SHAKE-128f`, and `X25519MLKEM768` *(included only when `IAM_TLS_ENABLED=true`)*.

`GET /ready` returns `ready`, `pqc_kat_verified`, `postgres_ok`, `vault_ok` and `outbox_lag_events`. The handler marks `ready` when KAT, PostgreSQL and Vault are ok. HTTP `503` when `ready` is false. `outbox_lag_events` is in the JSON and does not fail `ready` by itself.

Both exist on `:8460` and on `127.0.0.1:8462`.

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
curl -fsS http://127.0.0.1:8462/ready | jq .
```

| HTTP | When |
| :--- | :--- |
| `200` | `/health` with KAT ok; `/ready` with KAT, Postgres and Vault ok |
| `503` | KAT failed, or `/ready` with a dependency down |

Metrics: [Prometheus alerts and playbooks](alertas-prometheus-e-playbooks.md). Route map: [HTTP, gRPC, probes and metrics contract](../06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md).
