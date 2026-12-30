---
title: "Hardening de container, preflight e Dockerfile"
slug: "hardening-container-preflight-e-dockerfile"
sidebar_position: 4
category: "operacao-e-deploy"
order: 4
version: "1.1.0"
---

# Hardening de container, preflight e Dockerfile

A imagem de runtime roda como UID/GID `10001` (`sovereign`), com rootfs somente leitura no Compose e `cap_drop: ALL`. O [Dockerfile](../../Dockerfile) gera dois targets: `iam-server` (default) e `iam-worker`. O [deploy/preflight-check.sh](../../deploy/preflight-check.sh) bloqueia a subida quando RAM, portas, `.env` ou TLS falham.

Limites de orquestração (Kubernetes, systemd, HA) estão no [roadmap](roadmap-limites-e-features.md).

## O que o Dockerfile faz

Build multi-stage:

1. Builder `rust:1.100.1-slim-bookworm` compila `iam-server` e `iam-worker` com `CARGO_LOCKED=1` quando `Cargo.lock` existe.
2. Flags ELF: Full RELRO, `BIND_NOW`, stack não executável. O build falha se `readelf` não confirmar.
3. Rootfs Distroless (`FROM scratch`) montado a partir de `debian:bookworm-20261218-slim` com `apt-get dist-upgrade -y`: copia apenas `glibc`/`NSS`, `libgcc-s1`, `ca-certificates.crt`, `tini-static` e metadados SBOM em `/var/lib/dpkg/status.d/`. O build falha se `/bin/sh`, `curl`, `libssl`/`libcrypto`, `psql` ou `gcc` existirem no runtime.
4. Remove bits SUID/SGID. Cria usuário `sovereign` UID `10001`, home `/nonexistent`, shell `nologin`.
5. `iam-server` e `iam-worker` embarcam `/usr/local/bin/salus` para executar healthchecks nativos PQC (`salus healthcheck` e `salus healthcheck --worker`, sem `curl` nem OpenSSL); `iam-server` copia migrations somente leitura para `/app/migrations`.
6. `ENTRYPOINT` é `tini` + o binário. `USER 10001:10001`.

```bash
docker build --target iam-server -t salus-iam-auth/iam-server:1.1.0 .
docker build --target iam-worker -t salus-iam-auth/iam-worker:1.1.0 .
```

Healthcheck da imagem `iam-server` executa `/usr/local/bin/salus healthcheck` (Rust + `rustls`/`aws-lc-rs` `X25519MLKEM768`, zero OpenSSL), validando `/health` em HTTP ou HTTPS conforme `IAM_TLS_ENABLED` e exigindo `pqc_kat_verified: true`. Healthcheck da imagem `iam-worker` executa `/usr/local/bin/salus healthcheck --worker`, consultando `/health` na porta interna ou verificando processo ativo não-zumbi em `/proc`.

## O que o Compose aplica

| Controle | `iam-server` | `iam-worker` | `sovereign-iam-db` |
| :--- | :--- | :--- | :--- |
| `user` | `10001:10001` | `10001:10001` | imagem oficial |
| `read_only` | `true` | `true` | rootfs da imagem; dados no volume |
| `tmpfs` | `/tmp` 64m `noexec,nosuid` | igual | `/tmp` e `/run/postgresql` |
| `cap_drop` | `ALL` | `ALL` | `ALL` + caps mínimas do Postgres |
| `no-new-privileges` | sim | sim | sim |
| Portas no host | `:8460`, `:8461`, `127.0.0.1:8462` | nenhuma | `127.0.0.1:8469` |
| Memória | `768M` | `256M` | `1024M` |

Segredos fail-closed no Compose (`${VAR:?}`):

- `POSTGRES_PASSWORD`
- `IAM_VAULT_TOKEN`
- `IAM_PQC_MASTER_SEED_HEX`
- `IAM_BOOTSTRAP_SETUP_TOKEN`
- `IAM_BOT_DEFENSE_HMAC_SECRET`

Se qualquer uma estiver vazia, `docker compose` aborta antes de criar container.

```bash
# Deve falhar se o .env ainda tiver placeholders vazios nas chaves acima
docker compose --env-file .env config -q
```

O Compose não monta certificados TLS. Ver [tls-pqc-preflight-e-probes](tls-pqc-preflight-e-probes.md).

## Preflight antes do `up`

```bash
./deploy/preflight-check.sh
./deploy/preflight-check.sh --upgrade
./deploy/preflight-check.sh --env-file .env
```

O script lê `/proc/meminfo`, varre `:8460..8469`, audita `CHANGE_ME_*` e, com TLS ligado, exige certificado e chave legíveis com validade `>= 7` dias (`604800` s).

| Código | Constante | Ação |
| :--- | :--- | :--- |
| `0` | PASS | Seguir para `docker compose up` |
| `71` | `EXIT_INSUFFICIENT_RAM` | Liberar RAM, configurar swap, ou baixar o host mínimo só em laboratório via `MIN_AVAILABLE_RAM_MIB` / `MIN_ZEROSWAP_TOTAL_RAM_MIB` |
| `72` | `EXIT_PORT_CONFLICT` | Liberar a porta, ou passar `--upgrade` se a própria stack já escuta |
| `73` | `EXIT_ENV_UNSAFE` | Substituir todo `CHANGE_ME_*` |
| `74` | `EXIT_TLS_INVALID` | Corrigir path, permissão ou validade do certificado |

Dry-run de template (CI local, sem produção):

```bash
MIN_AVAILABLE_RAM_MIB=512 MIN_ZEROSWAP_TOTAL_RAM_MIB=1024 \
  ./deploy/preflight-check.sh --env-file .env.example --validate-template --upgrade
```

## Conferência depois do `up`

```bash
docker compose ps
docker inspect sovereign_iam_server --format '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}}'
docker inspect sovereign_iam_worker --format '{{.Config.User}} {{.HostConfig.ReadonlyRootfs}}'
docker compose exec iam-server /usr/local/bin/salus healthcheck
docker compose exec iam-worker /usr/local/bin/salus healthcheck --worker
curl -fsS http://127.0.0.1:8460/health | jq '{status, pqc_kat_verified}'
```

`docker inspect` deve confirmar `10001:10001` e `ReadonlyRootfs=true`, e o runtime Distroless não possui `/bin/sh`, `curl` nem OpenSSL.

## O que este guia não cobre

Unidade systemd, manifesto Kubernetes e réplicas HA não estão no repositório. Operação multi-host fica no roadmap.
