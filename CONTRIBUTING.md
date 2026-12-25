# Contributing to Salus IAM Auth

Thank you for contributing to **Salus IAM Auth**. Because this repository operates as an authentication authority, cryptographic key issuer, and authorization decision engine, every change is subject to deterministic compile-time, architectural, and security checks.

---

## Development Prerequisites

| Requirement | Minimum Version / Notes |
|---|---|
| Rust Toolchain | Rust `1.88+` (`edition = "2024"`) with `rustfmt` and `clippy` components installed |
| Native Build Tools | `cmake`, `gcc`, `g++`, `make`, `perl`, `pkg-config`, `protobuf-compiler` (`protoc`), and `jq` (required to compile `aws-lc-rs` and gRPC `tonic`/`prost` stubs) |
| Database & Backup CLI | PostgreSQL `16` (`psql`, `pg_dump`, `pg_restore`, `sha256sum`) for schema migrations and snapshot verification |
| Container Runtime | Docker Engine `27+` and Docker Compose v2 |

On Debian or Ubuntu workstations, install the native dependencies with:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  cmake gcc g++ jq libc6-dev make perl pkg-config protobuf-compiler postgresql-client
```

---

## Clone and Local Setup

```bash
git clone https://github.com/eriktonon/salus-iam-auth.git
cd salus-iam-auth
cargo test --workspace
```

Most domain, cryptographic KAT, OAuth 2.1, BotDefense, SCIM 2.0, Zanzibar DAG, and WORM anchor suites run hermetically in memory without requiring a running PostgreSQL container. To run the full container stack locally, follow the Docker Compose Quickstart in [README.md](README.md#quickstart-docker-compose).

---

## Mandatory Architectural and Code Rules

All Pull Requests are gated by `.github/workflows/ci.yml` and `.gitlab-ci.yml` against the invariants defined in [ARCHITECTURE-SPINE.md](ARCHITECTURE-SPINE.md).

### 1. Memory Safety and Zero Production Panics

Workspace lints in [Cargo.toml](Cargo.toml) enforce `unsafe_code = "deny"` together with `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and `clippy::panic = "deny"`.

Production code in `crates/*/src` and `bins/*/src` must propagate typed errors (`Result<T, KernelError>` or domain-specific error enums via `thiserror`) and keep secret material inside `Zeroizing<T>` buffers. `unwrap()` and `expect()` are permitted exclusively inside `#[cfg(test)]` modules and integration tests under `tests/`.

### 2. Hexagonal Crate Boundaries

The 15-member workspace is partitioned into 6 Shared Kernel crates (`crates/kernel-*`), 1 consumer verifier crate (`crates/iam-pqc-sdk`), 6 Bounded Contexts (`crates/bc-*`), and 2 binary composition roots (`bins/iam-server`, `bins/iam-worker`).

Three dependency rules are enforced in CI:
1. No Bounded Context may import another Bounded Context (`bc-X -> bc-Y` is forbidden). Cross-context coordination belongs in `bins/iam-server` or `bins/iam-worker` via domain port traits, or asynchronously via `kernel-outbox` (`CloudEvents v1.0`).
2. No `kernel-*` crate may depend on any `bc-*` crate.
3. `iam-pqc-sdk` must remain zero-DB and lightweight: it may only depend on `kernel-types` and `kernel-pqc`, never on `sqlx` or any `bc-*` crate.

### 3. File Size and Modularity Limits

Every Rust source file (`*.rs`) must stay at or below **`299` lines of code (LOC)**, and individual HTTP or gRPC transport handlers must stay at or below **`128` LOC**. Split cohesive responsibilities into focused submodules under `domain/`, `application/`, and `adapters/`.

### 4. Cryptography and Outbound Networking

Classical elliptic-curve operations must resolve exclusively to `ed25519-dalek 3.0.x` and `x25519-dalek 3.0.x` (`curve25519-dalek 5.x`); introducing legacy `2.x` versions into `Cargo.lock` breaks CI. TLS and HTTP transport must use `rustls >= 0.23.46` backed by `aws-lc-rs` (`X25519MLKEM768`) with zero OpenSSL dependencies. Never instantiate `reqwest::Client::new()` outside `crates/kernel-http-guard`; route external calls through `PublicWanClient` (DNS-pinned anti-SSRF) or `SovereignLanClient`.

### 5. PostgreSQL 16 Multi-Schema Isolation and Migrations

All SQL statements in `pg_*.rs` adapters must use static parameterized binds (`$1..$N`) with zero string concatenation. Cross-schema foreign keys and cross-schema `JOIN`s across the 7 schemas (`kernel`, `tenants`, `defense`, `authn`, `federation`, `authz`, `audit`) are prohibited, and no database connection or transaction may be held open across an external network `.await` call.

Whenever adding a new migration `migrations/V<N>__<description>.sql`:
1. Provide a matching deterministic rollback script at `migrations/rollback/V<N>__rollback.sql`.
2. Test snapshot backup and restore verification using `./scripts/db-backup.sh`.
3. Use `CREATE INDEX CONCURRENTLY IF NOT EXISTS` outside transaction blocks when adding indexes to high-churn production tables (`authn.sessions`, `authz.tuples`, `defense.consumed_nonces`, `kernel.outbox_events`).

---

## Local Verification Checklist

Run the full verification suite locally before pushing a branch:

```bash
# 1. Formatting check
cargo fmt --all -- --check

# 2. Strict Clippy lints across all targets
cargo clippy --workspace --all-targets -- -D warnings

# 3. Full workspace unit and integration test suite
cargo test --workspace

# 4. Hexagonal crate boundary and dalek 3.x audit
cargo metadata --no-deps --format-version 1 | jq -r '
  .packages[] as $p |
  ($p.dependencies[] | select(.kind == null or .kind == "build")) as $d |
  if (($p.name | startswith("bc-")) and ($d.name | startswith("bc-")) and ($p.name != $d.name)) then
    "FORBIDDEN bc->bc edge: \($p.name) -> \($d.name)"
  elif (($p.name | startswith("kernel-")) and ($d.name | startswith("bc-"))) then
    "FORBIDDEN kernel->bc edge: \($p.name) -> \($d.name)"
  elif ($p.name == "iam-pqc-sdk" and (($d.name | startswith("bc-")) or $d.name == "sqlx")) then
    "FORBIDDEN sdk->db/bc edge: \($p.name) -> \($d.name)"
  else
    empty
  end
'

# 5. Source file LOC budget check (all .rs files <= 299 LOC)
find crates bins -name '*.rs' -print0 | xargs -0 wc -l | awk '$2 != "total" && $1 > 299 { print "LOC_LIMIT_EXCEEDED:", $1, $2; bad=1 } END { exit bad }'

# 6. Docker Compose and preflight template dry-run
docker compose --env-file .env.example config -q
MIN_AVAILABLE_RAM_MIB=512 MIN_ZEROSWAP_TOTAL_RAM_MIB=1024 \
  ./deploy/preflight-check.sh --env-file .env.example --validate-template --upgrade

# 7. Bilingual docs integrity (manifests, files, matching slugs)
python3 - <<'PY'
import json, pathlib
root = pathlib.Path('.')
for man, base in [('docs/manifest.json','docs'), ('docs/en/manifest.json','docs/en')]:
    data = json.loads((root/man).read_text())
    arts = data['articles']
    assert len(arts) == 28, (man, len(arts))
    for art in arts:
        path = root/base/art['file']
        assert path.is_file() and path.stat().st_size > 0, path
        text = path.read_text()
        assert f'slug: "{art["slug"]}"' in text, path
pt = json.loads((root/'docs/manifest.json').read_text())
en = json.loads((root/'docs/en/manifest.json').read_text())
assert [a['slug'] for a in pt['articles']] == [a['slug'] for a in en['articles']]
assert [a['file'] for a in pt['articles']] == [a['file'] for a in en['articles']]
print('DOCS_INTEGRITY_OK')
PY
```

---

## Branching, Commit Conventions, and Pull Request Flow

1. Create a topic branch from `main` using `feat/<scope>`, `fix/<scope>`, `docs/<scope>`, `refactor/<scope>`, or `test/<scope>`.
2. Write commit messages following **Conventional Commits** (`feat(bc-authz-zanzibar): ...`, `fix(kernel-pqc): ...`, `docs: ...`). Never commit `.env` files, private keys, or real tokens.
3. Update [docs/contracts/openapi-v1.yaml](docs/contracts/openapi-v1.yaml), [docs/contracts/authz-v1.proto](docs/contracts/authz-v1.proto), and relevant guides under `docs/` whenever public endpoints, DTOs, or configuration variables change.
4. Open a Pull Request against `main` summarizing the problem, architectural trade-offs, test coverage added, and verification output.

### Documentation trees (`docs/` and `docs/en/`)

Salus IAM Auth is headless. There is no `#/docs` portal. Public operational guides live in two trees:

- Portuguese: `docs/<category>/<slug>.md`, indexed by [docs/manifest.json](docs/manifest.json)
- English: `docs/en/<category>/<slug>.md`, indexed by [docs/en/manifest.json](docs/en/manifest.json)

Rules:

1. Keep the same `slug` in both languages.
2. Every guide needs frontmatter with `title`, `slug`, `category`, `order` and `version` (currently `"1.0.0"`).
3. `docs/en/manifest.json` mirrors `docs/manifest.json` (same categories, slugs, `file` paths and order) with English titles and summaries.
4. Document only behavior that code, tests or scripts already implement. Put unsupported or unrehearsed items on the roadmap guide. Do not claim that documentation is complete.
5. Keep the long contracts (`docs/contracts/*`, `docs/database-model.md`, `docs/sdk-integration-guide.md`, `docs/runbook-sre.md`, `docs/security-audit-report.md`, ADR and plans). New guides link to those files. Do not duplicate OpenAPI.
6. Public docs use `https://iam.example.internal:8460` and `http://127.0.0.1:8460`. Do not publish private LAN addresses.
7. Discovery is per tenant slug created at bootstrap. Do not document a fixed public slug named `root`.
8. When a public endpoint, probe, environment variable or consumer contract changes, update both language trees and both manifests in the same change.

---

## License

By submitting a contribution to Salus IAM Auth, you agree that your contribution is licensed under the **Apache License, Version 2.0** ([LICENSE](LICENSE)).
