---
title: "TLS PQC, preflight e probes"
slug: "tls-pqc-preflight-e-probes"
sidebar_position: 2
category: "operacao-e-deploy"
order: 2
version: "1.0.0"
---

# TLS PQC, preflight e probes

TLS 1.3 com grupo `X25519MLKEM768` está implementado em `crates/kernel-pqc` (`rustls` + `aws-lc-rs`). O KAT de boot inclui o provider TLS. Isso prova o provider criptográfico. Não prova que o listener atual está em HTTPS.

Limites desta release (TLS default off, health anunciando a suíte com TLS desligado, Compose sem volume de certificados) estão no [roadmap](roadmap-limites-e-features.md).

## Estado do template

`.env.example` define `IAM_TLS_ENABLED=false`. Com a flag falsa, `IamServerConfig::effective_tls_paths()` devolve `(None, None)` e `iam-server` serve HTTP em `:8460` e `:8461`. O Compose healthcheck usa `http://127.0.0.1:8460/health`.

O teste `e2e_security_kek_proxy_headers` cobre `IAM_TLS_ENABLED=false` com caminho de certificado inexistente: o processo ignora o path e sobe.

Instâncias atuais no template local não negociam TLS. Um cliente HTTPS contra `:8460` falha com `wrong version number`.

`:8462` (`/metrics`, `/health`, `/ready` no loopback) sobe sempre em HTTP via `axum::serve`, mesmo com TLS ligado em `:8460`/`:8461`.

`IAM_TLS_HYBRID_GROUP` e `IAM_TLS_MIN_VERSION` aparecem no template. Nenhum `.rs` as lê.

## Quando TLS PQC entra em operação

TLS PQC é suportado quando `IAM_TLS_ENABLED=true` e os arquivos em `IAM_TLS_CERT_PATH` / `IAM_TLS_KEY_PATH` existem e são legíveis dentro do processo. Sem a flag, caminhos de certificado são ignorados.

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

O [docker-compose.yml](../../docker-compose.yml) atual não declara volume de certificados em `iam-server`. Os paths default apontam para `/etc/sovereign-iam/certs/` dentro do container. Sem um bind mount, `IAM_TLS_ENABLED=true` não encontra os arquivos gerados no host. Inclua o mount antes de ligar TLS:

```yaml
    volumes:
      - ./certs:/etc/sovereign-iam/certs:ro
```

Ajuste `IAM_TLS_CERT_PATH` e `IAM_TLS_KEY_PATH` para os arquivos montados. Rode o preflight. Com TLS ligado, certificado ilegível ou com validade menor que 7 dias sai com código `74`.

Probe com TLS:

```bash
curl -fsS --cacert ./certs/iam-server.crt \
  --resolve iam.example.internal:8460:127.0.0.1 \
  https://iam.example.internal:8460/health | jq .
```

Handshake:

```bash
openssl s_client -connect 127.0.0.1:8460 -tls1_3 -servername localhost </dev/null
```

O cookie Phantom sai com `Secure`. Browser descarta esse cookie em `http://`. Login web real pede HTTPS.

## Preflight

```bash
./deploy/preflight-check.sh
./deploy/preflight-check.sh --upgrade
MIN_AVAILABLE_RAM_MIB=512 MIN_ZEROSWAP_TOTAL_RAM_MIB=1024 \
  ./deploy/preflight-check.sh --env-file .env.example --validate-template --upgrade
```

| Código | Gate |
| :--- | :--- |
| `0` | RAM, portas, `.env` e TLS (se ligado) ok |
| `64` | Argumento inválido |
| `71` | RAM insuficiente ou host zero-swap abaixo do teto |
| `72` | Porta `:8460..8469` ocupada |
| `73` | `CHANGE_ME_*` restante |
| `74` | TLS ligado e certificado inválido ou a menos de 7 dias do vencimento |

`--upgrade` aceita portas já ocupadas pela própria stack. `--validate-template` permite `CHANGE_ME_*` para dry-run de CI.

O preflight lê `IAM_TLS_CERT_PATH` do arquivo `.env` no host. Esse path precisa ser legível no host. O processo dentro do container lê o path montado.

## Probes

`GET /health` (público) devolve `status`, `service` (`sovereign-iam`), `version`, `pqc_kat_verified` e `active_suites`. KAT falho vira `503`.

Suítes anunciadas: `X25519MLKEM768`, `X25519+ML-KEM-768+AES-256-GCM`, `Ed25519+ML-DSA-65`, `SLH-DSA-SHAKE-128f`. A lista descreve suítes compiladas. Com TLS desligado, `:8460` continua HTTP.

`GET /ready` devolve `ready`, `pqc_kat_verified`, `postgres_ok`, `vault_ok` e `outbox_lag_events`. O handler marca `ready` quando KAT, PostgreSQL e Vault estão ok. HTTP `503` quando `ready` é falso. `outbox_lag_events` entra no JSON e não derruba `ready` sozinho.

Ambos existem em `:8460` e em `127.0.0.1:8462`.

```bash
curl -fsS http://127.0.0.1:8460/health | jq .
curl -fsS http://127.0.0.1:8460/ready | jq .
curl -fsS http://127.0.0.1:8462/health | jq .
curl -fsS http://127.0.0.1:8462/ready | jq .
```

| HTTP | Quando |
| :--- | :--- |
| `200` | `/health` com KAT ok; `/ready` com KAT, Postgres e Vault ok |
| `503` | KAT falhou, ou `/ready` com dependência fora |

Métricas: [alertas-prometheus-e-playbooks](alertas-prometheus-e-playbooks.md). Mapa de rotas: [contrato-http-grpc-probes-e-metricas](../06-referencia-api-e-seguranca/contrato-http-grpc-probes-e-metricas.md).
