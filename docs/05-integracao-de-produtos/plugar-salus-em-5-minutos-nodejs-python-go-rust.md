---
title: "Plugar o Salus em 5 Minutos: Node.js, Python, Go e Rust"
slug: "plugar-salus-em-5-minutos-nodejs-python-go-rust"
sidebar_position: 0
category: "integracao-de-produtos"
order: 0
version: "1.1.0"
---

# Plugar o Salus em 5 Minutos: Node.js, Python, Go e Rust

Este guia mostra o caminho mais curto para acoplar autenticação humana (OIDC + Passkeys), proteção de APIs backend e chamadas serviço-a-serviço pós-quânticas (`ML-DSA-65` `DPoP` + Google Zanzibar) a um produto novo ou existente.

Se o `iam-server` já estiver rodando localmente ([Quickstart em 60s](../02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md)), você pode inspecionar todas as rotas ao vivo no navegador:

- **Portal Interativo da API (Zero-CDN):** `http://127.0.0.1:8460/docs`
- **Especificação OpenAPI 3.1 ao vivo:** `http://127.0.0.1:8460/openapi.yaml` (ou `/api/v1/openapi.yaml`)
- **Referência completa de payloads e erros:** [referencia-pratica-api-payloads-e-erros](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)

---

## 1. Mapa de Arquitetura em 30 Segundos

Seu produto não armazena senhas, não implementa TOTP e não mantém tabelas locais de sessão de identidade. O Salus opera como **Identity Provider (IdP)** e **Policy Decision Point (PDP)**; sua aplicação consome tokens padrão e aplica permissões como **Relying Party (RP)** e **Policy Enforcement Point (PEP)**.

```mermaid
flowchart LR
    subgraph Humano["1. Login Humano (Web / SPA / Mobile)"]
        U["Navegador do Usuario"] -->|"1. Clica Entrar"| APP["Seu Produto (Node / Python / Go / Rust)"]
        APP -->|"2. Redirect PKCE S256"| HUI["Salus Hosted Login (/t/{slug}/login)"]
        HUI -->|"3. Code -> POST /oauth2/token (Basic Auth)"| APP
    end

    subgraph ApiBackend["2. Proteger sua API Backend"]
        CLIENT["Frontend BFF ou CLI"] -->|"Authorization: Bearer <at+jwt>"| API["Sua API"]
        API -.->|"Verifica Ed25519/EdDSA em memoria (< 0.3 ms)"| JWKS["GET /t/{slug}/.well-known/jwks.json"]
    end

    subgraph ZeroTrust["3. S2S Pos-Quantico Auth 2027 & Zanzibar"]
        AGENT["Worker / Agente / Daemon"] -->|"Authorization: DPoP + DPoP (ML-DSA-65 < 8 KB)"| API
        API -.->|"Verifica AKP / RFC 10073 (< 0.25 ms Rust / 28.4 us Go)"| PJWKS["GET /t/{slug}/.well-known/pqc-jwks.json"]
        API -->|"POST /authz/check + X-Authz-Zookie (< 2 ms)"| ZANZ["Salus Zanzibar (:8460 REST / :8461 gRPC)"]
    end
```

Escolha apenas as linhas que seu produto precisa hoje:

| Necessidade do Produto | Caminho Recomendado | Credencial e Custo de Verificação |
| :--- | :--- | :--- |
| **1. Login Humano Web / SPA** | **OIDC Padrão + Hosted Login** (`/t/{slug}/login` e `/t/{slug}/consent`) com `PKCE S256` e `client_secret_basic` | Sessão no seu BFF + `access_token` `EdDSA`/`Ed25519` de 3 partes (`~640 B`). Zero tela de login para construir. |
| **2. Proteger sua API Backend** | **Verificação JWT offline** contra `/t/{slug}/.well-known/jwks.json` (recusando `token_use == "id"`) | `< 0,3 ms` em memória com qualquer biblioteca JWT padrão (`jose`, `PyJWT`, `go-oidc`, `iam-pqc-sdk`). Zero chamada ao Salus por request. |
| **3. S2S Pós-Quântico Auth 2027 e Permissões Finas** | **`ML-DSA-65` `DPoP`** (`RFC 9449` + `RFC 9964` `AKP`, `< 8 KB`) ou **`RFC 10073`** + **Zanzibar `/authz/check`** | Verificação PQC offline (`28,4 µs` em Go puro `circl`, `< 0,25 ms` em Rust `iam-pqc-sdk`) + grafo ReBAC/ABAC com `X-Authz-Zookie` em `p95 < 2 ms`. |

---

## 2. Passo 0 (30 Segundos): Provisionar sua Aplicação em 1 Comando

Crie um manifesto declarativo `my-app-bootstrap.json` definindo seu tenant (`my-app`), um cliente web OIDC (`confidential_web`), um cliente S2S pós-quântico (`s2s_pqc_service`) e um usuário inicial de teste:

```json
{
  "root": {
    "org_name": "My Product Org",
    "tenant_slug": "root",
    "admin_email": "root-admin@myproduct.example.internal",
    "admin_display_name": "Root Admin",
    "admin_password": null
  },
  "tenant": {
    "slug": "my-app",
    "display_name": "My Product Realm",
    "allow_self_registration": false,
    "session_ttl_seconds": 28800,
    "bot_defense_mode": "sovereign_lan_offline"
  },
  "oidc_web_app": {
    "name": "My Product Web BFF",
    "app_kind": "confidential_web",
    "redirect_uris": [
      "http://127.0.0.1:3000/auth/callback",
      "http://localhost:3000/auth/callback"
    ],
    "allowed_grant_types": [
      "authorization_code",
      "refresh_token",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": [
      "openid",
      "profile",
      "email",
      "myapp:read",
      "myapp:write"
    ],
    "require_dpop": false,
    "first_party_skip_consent": true
  },
  "s2s_pqc_app": {
    "name": "My Product Background Worker",
    "app_kind": "s2s_pqc_service",
    "redirect_uris": [],
    "allowed_grant_types": [
      "client_credentials",
      "urn:ietf:params:oauth:grant-type:token-exchange"
    ],
    "allowed_scopes": [
      "myapp:worker",
      "myapp:tenant:*",
      "iam:authz:check"
    ],
    "require_dpop": true,
    "first_party_skip_consent": true,
    "default_audience": "my-app-api",
    "default_scope": "myapp:worker iam:authz:check"
  },
  "users": [
    {
      "email": "dev@myproduct.example.internal",
      "display_name": "Product Developer",
      "role": "admin",
      "permissions": ["iam:admin", "myapp:read", "myapp:write"],
      "password": null
    }
  ]
}
```

Aplique o manifesto com `salus bootstrap apply` (idempotente — pode rodar repetidas vezes sem duplicar registros):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file ./my-app-bootstrap.json \
  --out-creds ./out-creds
```

Saída no terminal:

```json
{
  "status": "applied",
  "root_bootstrap": "already_bootstrapped",
  "tenant_id": "0193d010-4a00-7000-8b11-001122334455",
  "tenant_slug": "my-app",
  "issuer": "http://127.0.0.1:8460/t/my-app",
  "oidc_web_client_id": "cli_0193d0104b1270009c01aabbccddeeff",
  "s2s_pqc_client_id": "cli_0193d0104c8870008d02112233445566",
  "users_count": 1,
  "artifacts_written": [
    "./out-creds/my-app-oidc.env",
    "./out-creds/salus-agent-creds.json"
  ]
}
```

Os dois arquivos gravados com permissão `0600` contêm tudo o que suas aplicações precisam:

1. **`./out-creds/my-app-oidc.env`** (para Web / BFF OIDC):
   ```dotenv
   SALUS_OIDC_ISSUER=http://127.0.0.1:8460/t/my-app
   SALUS_OIDC_DISCOVERY_URL=http://127.0.0.1:8460/t/my-app/.well-known/openid-configuration
   SALUS_OIDC_JWKS_URL=http://127.0.0.1:8460/t/my-app/.well-known/jwks.json
   SALUS_PQC_JWKS_URL=http://127.0.0.1:8460/t/my-app/.well-known/pqc-jwks.json
   SALUS_TENANT_ID=0193d010-4a00-7000-8b11-001122334455
   SALUS_TENANT_SLUG=my-app
   SALUS_OIDC_CLIENT_ID=cli_0193d0104b1270009c01aabbccddeeff
   SALUS_OIDC_CLIENT_SECRET=<client_secret_gerado_uma_unica_vez>
   SALUS_OIDC_REDIRECT_URIS=http://127.0.0.1:3000/auth/callback,http://localhost:3000/auth/callback
   ```
2. **`./out-creds/salus-agent-creds.json`** (para S2S `ML-DSA-65` `DPoP` + senha inicial do usuário de teste em `provisioned_users[0].initial_password`):
   ```json
   {
     "issuer": "http://127.0.0.1:8460/t/my-app",
     "issuer_url": "http://127.0.0.1:8460/t/my-app",
     "token_endpoint": "http://127.0.0.1:8460/t/my-app/oauth2/token",
     "tenant_id": "0193d010-4a00-7000-8b11-001122334455",
     "tenant_slug": "my-app",
     "client_id": "cli_0193d0104c8870008d02112233445566",
     "client_secret": "<s2s_client_secret>",
     "require_dpop": true,
     "audience": "my-app-api",
     "scope": "myapp:worker iam:authz:check",
     "dpop_seed_hex": "<64_hex_chars_32_bytes_csprng>",
     "dpop_jkt_ed25519": "<thumbprint_rfc7638_okp>",
     "dpop_jkt_mldsa65": "<thumbprint_rfc9964_akp>",
     "dpop_jkt_mldsa65_ed25519_sha512": "<thumbprint_rfc10073>"
   }
   ```

---

## 3. Receitas Copy-Paste Prontas para Rodar (4 Stacks)

### 3.1. Node.js / TypeScript (Hono / Express / Next.js Route Handlers)

Instale apenas a biblioteca padrão `jose`:

```bash
npm install hono @hono/node-server jose
```

Arquivo `server.ts` completo com redirect `PKCE S256` para o Hosted Login, troca de código via `client_secret_basic`, middleware de verificação JWT offline (`EdDSA` / `Ed25519`) e consulta Zanzibar `/authz/check`:

```typescript
import { createHash, randomBytes } from "node:crypto";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";

const ISSUER = process.env.SALUS_OIDC_ISSUER!; // ex.: http://127.0.0.1:8460/t/my-app
const TENANT_ID = process.env.SALUS_TENANT_ID!;
const CLIENT_ID = process.env.SALUS_OIDC_CLIENT_ID!;
const CLIENT_SECRET = process.env.SALUS_OIDC_CLIENT_SECRET!;
const REDIRECT_URI = "http://127.0.0.1:3000/auth/callback";
const EXPECTED_AUDIENCE = process.env.SALUS_API_AUDIENCE ?? CLIENT_ID;
const SALUS_BASE_URL = new URL(ISSUER).origin;

// Cache em memoria das chaves publicas OKP Ed25519 do tenant (zero I/O por request)
const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));

function base64Url(buf: Buffer): string {
  return buf.toString("base64url");
}

function basicAuthHeader(clientId: string, clientSecret: string): string {
  const encoded = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
  return `Basic ${Buffer.from(encoded, "utf8").toString("base64")}`;
}

// 1. Verificador offline de access_token (< 0.3 ms, rejeita id_token em rotas de API)
export async function verifySalusAccessToken(rawToken: string): Promise<JWTPayload> {
  const { payload, protectedHeader } = await jwtVerify(rawToken, JWKS, {
    issuer: ISSUER,
    audience: EXPECTED_AUDIENCE,
    algorithms: ["EdDSA", "Ed25519"],
    clockTolerance: 30,
  });
  if (payload.token_use === "id" || protectedHeader.typ === "id+jwt") {
    throw new Error("OIDC id_token cannot be used as an API access_token");
  }
  return payload;
}

// 2. Helper Google Zanzibar (/authz/check com consistencia causal Zookie)
export async function checkZanzibarPermission(params: {
  accessToken: string;
  subject: string;
  relation: string;
  object: string;
  zookie?: string;
}): Promise<boolean> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${params.accessToken}`,
    "Content-Type": "application/json",
  };
  if (params.zookie) headers["X-Authz-Zookie"] = params.zookie;

  const res = await fetch(`${SALUS_BASE_URL}/api/v1/tenants/${TENANT_ID}/authz/check`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      subject: params.subject,
      relation: params.relation,
      object: params.object,
      consistency: params.zookie
        ? { mode: "at_least_as_fresh", zookie: params.zookie }
        : { mode: "minimize_latency" },
    }),
  });
  if (!res.ok) return false;
  const data = (await res.json()) as { allowed: boolean };
  return data.allowed === true;
}

const app = new Hono();

// Rota 1: Redireciona o navegador para o Salus Hosted Login com PKCE S256
app.get("/auth/login", (c) => {
  const verifier = base64Url(randomBytes(32));
  const challenge = base64Url(createHash("sha256").update(verifier).digest());
  const state = base64Url(randomBytes(16));
  const nonce = base64Url(randomBytes(16));

  setCookie(c, "oidc_pkce", JSON.stringify({ verifier, state, nonce }), {
    httpOnly: true,
    secure: ISSUER.startsWith("https://"),
    sameSite: "Lax",
    path: "/",
    maxAge: 300,
  });

  const authorizeUrl = new URL(`${ISSUER}/oauth2/authorize`);
  authorizeUrl.searchParams.set("client_id", CLIENT_ID);
  authorizeUrl.searchParams.set("redirect_uri", REDIRECT_URI);
  authorizeUrl.searchParams.set("response_type", "code");
  authorizeUrl.searchParams.set("scope", "openid profile email myapp:read");
  authorizeUrl.searchParams.set("state", state);
  authorizeUrl.searchParams.set("nonce", nonce);
  authorizeUrl.searchParams.set("code_challenge", challenge);
  authorizeUrl.searchParams.set("code_challenge_method", "S256");

  // Sem sessao no Salus, /oauth2/authorize redireciona 302 -> /t/my-app/login automaticamente
  return c.redirect(authorizeUrl.toString(), 302);
});

// Rota 2: Callback OIDC — troca code + code_verifier usando client_secret_basic
app.get("/auth/callback", async (c) => {
  const code = c.req.query("code");
  const returnedState = c.req.query("state");
  const saved = JSON.parse(getCookie(c, "oidc_pkce") ?? "{}");

  if (!code || !saved.verifier || returnedState !== saved.state) {
    return c.json({ error: "INVALID_OIDC_CALLBACK" }, 400);
  }

  // Importante (RFC 6749 §2.3): ao usar Authorization: Basic, NAO envie client_secret no body
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    redirect_uri: REDIRECT_URI,
    code,
    code_verifier: saved.verifier,
  });

  const tokenRes = await fetch(`${ISSUER}/oauth2/token`, {
    method: "POST",
    headers: {
      Authorization: basicAuthHeader(CLIENT_ID, CLIENT_SECRET),
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body,
  });
  if (!tokenRes.ok) {
    return c.json({ error: "TOKEN_EXCHANGE_FAILED", detail: await tokenRes.text() }, 401);
  }

  const tokens = (await tokenRes.json()) as {
    access_token: string;
    id_token?: string;
    expires_in: number;
  };

  const profileRes = await fetch(`${ISSUER}/oauth2/userinfo`, {
    headers: { Authorization: `Bearer ${tokens.access_token}` },
  });
  const userinfo = await profileRes.json();

  return c.json({ authenticated: true, userinfo, expires_in: tokens.expires_in });
});

// Rota 3: Endpoint de API protegido por JWT EdDSA offline + permissao fina Zanzibar
app.get("/api/projects/:projectId", async (c) => {
  const auth = c.req.header("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) {
    return c.json({ error: "UNAUTHORIZED" }, 401);
  }
  const rawToken = auth.slice("Bearer ".length).trim();

  try {
    const claims = await verifySalusAccessToken(rawToken);
    const allowed = await checkZanzibarPermission({
      accessToken: rawToken,
      subject: `user:${claims.sub}`,
      relation: "viewer",
      object: `project:${c.req.param("projectId")}`,
      zookie: c.req.header("X-Authz-Zookie"),
    });
    if (!allowed) {
      return c.json({ error: "FORBIDDEN" }, 403);
    }
    return c.json({ project_id: c.req.param("projectId"), viewer: claims.sub });
  } catch {
    return c.json({ error: "UNAUTHORIZED" }, 401);
  }
});

serve({ fetch: app.fetch, port: 3000 });
```

---

### 3.2. Python / FastAPI (`authlib` + `PyJWT` `EdDSA` + `httpx`)

Instale as dependências padrão:

```bash
pip install fastapi uvicorn authlib httpx "pyjwt[crypto]" itsdangerous
```

Arquivo `app.py` com login/callback OIDC (`PKCE S256`), dependência `Depends(verify_salus_token)` validando `EdDSA` localmente via JWKS e checagem Zanzibar:

```python
import os
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt
from authlib.integrations.starlette_client import OAuth
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from jwt import PyJWKClient
from starlette.middleware.sessions import SessionMiddleware

ISSUER = os.environ["SALUS_OIDC_ISSUER"].rstrip("/")  # ex.: http://127.0.0.1:8460/t/my-app
TENANT_ID = os.environ["SALUS_TENANT_ID"]
CLIENT_ID = os.environ["SALUS_OIDC_CLIENT_ID"]
CLIENT_SECRET = os.environ["SALUS_OIDC_CLIENT_SECRET"]
EXPECTED_AUDIENCE = os.environ.get("SALUS_API_AUDIENCE", CLIENT_ID)
parsed = urlparse(ISSUER)
SALUS_BASE_URL = f"{parsed.scheme}://{parsed.netloc}"

app = FastAPI(title="My Product FastAPI + Salus IAM")
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"])

# 1. Cliente OIDC com Discovery automatico + PKCE S256 + client_secret_basic
oauth = OAuth()
oauth.register(
    name="salus",
    server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    client_kwargs={
        "scope": "openid profile email myapp:read",
        "code_challenge_method": "S256",
        "token_endpoint_auth_method": "client_secret_basic",
    },
)

# 2. Cache local do JWKS OKP Ed25519 (recarrega automaticamente em rotacao de kid)
jwks_client = PyJWKClient(f"{ISSUER}/.well-known/jwks.json", cache_keys=True)


def verify_salus_token(authorization: str = Header(default="")) -> dict[str, Any]:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer access token")
    raw_token = authorization.removeprefix("Bearer ").strip()
    try:
        unverified_header = jwt.get_unverified_header(raw_token)
        if unverified_header.get("typ") in ("id+jwt", "id_token"):
            raise HTTPException(status_code=401, detail="id_token rejected on API route")

        signing_key = jwks_client.get_signing_key_from_jwt(raw_token)
        claims: dict[str, Any] = jwt.decode(
            raw_token,
            signing_key.key,
            algorithms=["EdDSA"],
            issuer=ISSUER,
            audience=EXPECTED_AUDIENCE,
            leeway=30,
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc

    if claims.get("token_use") == "id":
        raise HTTPException(status_code=401, detail="OIDC id_token cannot authorize API calls")
    claims["_raw_token"] = raw_token
    return claims


async def require_zanzibar_permission(
    access_token: str,
    subject: str,
    relation: str,
    obj: str,
    zookie: str | None = None,
) -> None:
    headers = {"Authorization": f"Bearer {access_token}"}
    consistency: dict[str, Any] = {"mode": "minimize_latency"}
    if zookie:
        headers["X-Authz-Zookie"] = zookie
        consistency = {"mode": "at_least_as_fresh", "zookie": zookie}

    async with httpx.AsyncClient(timeout=2.0) as client:
        resp = await client.post(
            f"{SALUS_BASE_URL}/api/v1/tenants/{TENANT_ID}/authz/check",
            headers=headers,
            json={
                "subject": subject,
                "relation": relation,
                "object": obj,
                "consistency": consistency,
            },
        )
    if resp.status_code != 200 or not resp.json().get("allowed", False):
        raise HTTPException(status_code=403, detail="Forbidden by Salus Zanzibar policy")


@app.get("/auth/login")
async def login(request: Request):
    redirect_uri = str(request.url_for("auth_callback"))
    return await oauth.salus.authorize_redirect(request, redirect_uri)


@app.get("/auth/callback")
async def auth_callback(request: Request):
    token = await oauth.salus.authorize_access_token(request)
    resp = await oauth.salus.get(f"{ISSUER}/oauth2/userinfo", token=token)
    resp.raise_for_status()
    return {"userinfo": resp.json(), "scope": token.get("scope")}


@app.get("/api/reports/{report_id}")
async def get_report(
    report_id: str,
    claims: dict[str, Any] = Depends(verify_salus_token),
    x_authz_zookie: str | None = Header(default=None),
):
    await require_zanzibar_permission(
        access_token=claims["_raw_token"],
        subject=f"user:{claims['sub']}",
        relation="viewer",
        obj=f"report:{report_id}",
        zookie=x_authz_zookie,
    )
    return {"report_id": report_id, "principal_id": claims["sub"], "amr": claims.get("amr", [])}
```

---

### 3.3. Go (`net/http` / Gin): OIDC Padrão + Verificador Pós-Quântico `ML-DSA-65` `DPoP` (`28,4 µs`)

Esta receita combina os dois fluxos validados em produção no **Lastro (`backup-control`)** com `CGO_ENABLED=0`:

1. **Login Humano OIDC** com `github.com/coreos/go-oidc/v3/oidc` e `golang.org/x/oauth2` (`PKCE S256` + `nonce`).
2. **Verificação Pós-Quântica `ML-DSA-65` (`RFC 9964` `AKP`) + `DPoP` (`RFC 9449`)** offline em **`28,4 µs`** usando `github.com/cloudflare/circl/sign/mldsa/mldsa65`.

```bash
go get github.com/coreos/go-oidc/v3/oidc golang.org/x/oauth2 github.com/cloudflare/circl@latest
```

```go
package salusauth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// 1. Setup OIDC Humano (Discovery + PKCE S256 + client_secret_basic)
type OIDCClient struct {
	Provider *oidc.Provider
	Config   oauth2.Config
	Verifier *oidc.IDTokenVerifier
}

func NewOIDCClient(ctx context.Context, issuer, clientID, clientSecret, redirectURL string) (*OIDCClient, error) {
	provider, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	return &OIDCClient{
		Provider: provider,
		Config: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint:     provider.Endpoint(), // AuthStyleAuto usa client_secret_basic
			RedirectURL:  redirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "myapp:read"},
		},
		Verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
	}, nil
}

// Gera URL de redirect para /t/{slug}/oauth2/authorize -> Hosted Login /t/{slug}/login
func (c *OIDCClient) AuthCodeURL(state, nonce, pkceVerifier string) string {
	return c.Config.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(pkceVerifier),
		oidc.Nonce(nonce),
	)
}

// 2. Verificador Offline Pos-Quantico RFC 9449 DPoP + RFC 9964 AKP ML-DSA-65 (28.4 us/op)
type dpopHeader struct {
	Typ string `json:"typ"`
	Alg string `json:"alg"`
	JWK struct {
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Pub string `json:"pub"`
	} `json:"jwk"`
}

type dpopClaims struct {
	Jti string `json:"jti"`
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Iat int64  `json:"iat"`
	Ath string `json:"ath"`
}

// ComputeAKPThumbprint calcula o thumbprint RFC 9964 §6 / RFC 7638 da chave ML-DSA-65:
// Base64RawURL(SHA-256('{"alg":"ML-DSA-65","kty":"AKP","pub":"<pub_b64u>"}'))
func ComputeAKPThumbprint(pubB64U string) string {
	canonical := `{"alg":"ML-DSA-65","kty":"AKP","pub":"` + pubB64U + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifyMLDSA65DPoP valida prova DPoP pos-quantica vinculada ao claim cnf.jkt do access_token.
// Em producao, adicione um ring-buffer de JTI (ex.: 8192 slots, TTL 120s) para bloquear replay single-use.
func VerifyMLDSA65DPoP(
	r *http.Request,
	rawAccessToken string,
	expectedCnfJKT string,
	canonicalHTU string,
	consumeJTI func(jti string) bool,
) error {
	rawProof := strings.TrimSpace(r.Header.Get("DPoP"))
	parts := strings.Split(rawProof, ".")
	if len(parts) != 3 || expectedCnfJKT == "" {
		return errors.New("missing or malformed DPoP proof")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return err
	}
	var hdr dpopHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return err
	}
	if !strings.EqualFold(hdr.Typ, "dpop+jwt") || hdr.Alg != "ML-DSA-65" ||
		hdr.JWK.Kty != "AKP" || hdr.JWK.Alg != "ML-DSA-65" {
		return errors.New("DPoP header must be typ=dpop+jwt alg=ML-DSA-65 kty=AKP")
	}

	pubBytes, err := base64.RawURLEncoding.DecodeString(hdr.JWK.Pub)
	if err != nil || len(pubBytes) != mldsa65.PublicKeySize {
		return errors.New("invalid ML-DSA-65 public key length (expected 1952 B)")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sigBytes) != mldsa65.SignatureSize {
		return errors.New("invalid ML-DSA-65 signature length (expected 3309 B)")
	}

	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pubBytes); err != nil {
		return err
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if !mldsa65.Verify(&pk, signingInput, nil, sigBytes) {
		return errors.New("ML-DSA-65 signature verification failed")
	}

	jkt := ComputeAKPThumbprint(hdr.JWK.Pub)
	if subtle.ConstantTimeCompare([]byte(jkt), []byte(expectedCnfJKT)) != 1 {
		return errors.New("DPoP JWK thumbprint mismatch with access_token cnf.jkt")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	var claims dpopClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return err
	}

	athSum := sha256.Sum256([]byte(rawAccessToken))
	expectedATH := base64.RawURLEncoding.EncodeToString(athSum[:])
	if subtle.ConstantTimeCompare([]byte(claims.Ath), []byte(expectedATH)) != 1 {
		return errors.New("DPoP ath access token hash mismatch")
	}
	if claims.Htm != r.Method || claims.Htu != canonicalHTU {
		return errors.New("DPoP htm/htu mismatch")
	}
	now := time.Now().UTC().Unix()
	if claims.Iat < now-60 || claims.Iat > now+60 {
		return errors.New("DPoP iat outside 60s skew window")
	}
	if consumeJTI != nil && !consumeJTI(claims.Jti) {
		return errors.New("DPoP jti replay detected")
	}
	return nil
}
```

---

### 3.4. Rust / Axum (`iam-pqc-sdk` Zero-DB + `DPoP` + Propagação `X-Authz-Zookie`)

A crate `iam-pqc-sdk` não possui dependência de `sqlx` nem de banco de dados. Ela valida em `< 0,25 ms` qualquer modalidade emitida pelo Salus:

- JWS clássico de 3 partes (`Ed25519` RFC 9864 / `EdDSA` via `verify_eddsa_oidc_jwt`, incluindo OIDC e Perfil 2 `at+jwt` compacto `< 8 KB` com `DPoP` `ML-DSA-65`)
- JWS composto pós-quântico não-separável de 3 partes (**RFC 10073** `MLDSA65-Ed25519-SHA512` via `verify_pqc_access_token`, incluindo Perfil 1 `< 8 KB` com `DPoP` `Ed25519`)
- JWS pós-quântico puro de 3 partes (**RFC 9964 `AKP`** `ML-DSA-65` via `verify_pqc_access_token`)
- Token híbrido legado de 4 partes (`SovereignHybridPQC`)
- Provas **RFC 9449 `DPoP`** (`Ed25519`, `ML-DSA-65` e `MLDSA65-Ed25519-SHA512`)

Adicione no `Cargo.toml` do seu serviço:

```toml
[dependencies]
axum = "0.8"
chrono = "0.4"
iam-pqc-sdk = { git = "https://github.com/eriktonon/salus-iam-auth.git", tag = "v1.1.0" }
kernel-pqc = { git = "https://github.com/eriktonon/salus-iam-auth.git", tag = "v1.1.0" }
```

Middleware Axum completo com proteção contra downgrade `DPoP -> Bearer` e extração de `X-Authz-Zookie`:

```rust
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;
use chrono::Utc;
use iam_pqc_sdk::{
    AUTHZ_ZOOKIE_HEADER, TokenVerificationOptions, ZookieConsistencyHelper,
    verify_dpop_proof, verify_pqc_access_token,
};
use kernel_pqc::{JwtClaims, PqcJwksDocument};

#[derive(Clone)]
pub struct SalusVerifierState {
    pub issuer: String,
    pub audience: String,
    pub public_base_url: String,
    /// Documento GET /t/{slug}/.well-known/pqc-jwks.json atualizado em background (ex.: a cada 5 min)
    pub pqc_jwks: Arc<PqcJwksDocument>,
}

#[derive(Clone, Debug)]
pub struct AuthenticatedCaller {
    pub claims: JwtClaims,
    pub causal_zookie: Option<u64>,
}

pub async fn salus_auth_middleware(
    State(verifier): State<Arc<SalusVerifierState>>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    let headers: &HeaderMap = req.headers();
    let raw_auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let (scheme, raw_token) = raw_auth
        .split_once(' ')
        .map(|(s, t)| (s.trim(), t.trim()))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let now = Utc::now();
    let opts = TokenVerificationOptions::new(&verifier.issuer, &verifier.audience, now);
    // Para tokens PQC (Perfil 1 RFC 10073 / AKP ML-DSA-65); para Perfil 2 EdDSA compacto use verify_eddsa_oidc_jwt
    let claims = verify_pqc_access_token(raw_token, &verifier.pqc_jwks, &opts)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if claims.token_use.as_deref() == Some("id") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Se o token possui cnf.jkt, exigir esquema Authorization: DPoP + prova RFC 9449 valida
    if let Some(ref cnf) = claims.cnf {
        if !scheme.eq_ignore_ascii_case("DPoP") {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let dpop_hdr = headers
            .get("dpop")
            .and_then(|v| v.to_str().ok())
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let full_url = format!("{}{}", verifier.public_base_url, req.uri().path());
        verify_dpop_proof(
            dpop_hdr,
            req.method().as_str(),
            &full_url,
            Some(raw_token),
            Some(cnf.jkt.as_str()),
            now,
            60,
        )
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    } else if !scheme.eq_ignore_ascii_case("Bearer") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Extrai X-Authz-Zookie (se enviado pelo cliente apos mutacao de permissao) para Check Zanzibar
    let zookie_raw = headers.get(AUTHZ_ZOOKIE_HEADER).and_then(|v| v.to_str().ok());
    let causal_zookie = ZookieConsistencyHelper::parse_incoming_header(zookie_raw)
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .map(|z| z.as_u64());

    req.extensions_mut().insert(AuthenticatedCaller {
        claims,
        causal_zookie,
    });
    Ok(next.run(req).await)
}
```

---

## 4. Próximos Passos

- Testar chamadas `curl`, payloads completos e resolver qualquer erro `401`/`403`/`422`/`431` em segundos: [referencia-pratica-api-payloads-e-erros](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md).
- Modelar permissões hierárquicas RBAC + ReBAC + ABAC no Zanzibar: [zanzibar-schema-tuples-check-e-zookie](zanzibar-schema-tuples-check-e-zookie.md).
- Ver exemplos de arquiteturas reais integradas ao Salus (Lastro, Wally West e Aegis): [wally-west-aegis-e-novos-produtos](wally-west-aegis-e-novos-produtos.md).
