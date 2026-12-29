---
title: "Plug Salus In 5 Minutes: Node.js, Python, Go, and Rust"
slug: "plugar-salus-em-5-minutos-nodejs-python-go-rust"
sidebar_position: 0
category: "integracao-de-produtos"
order: 0
version: "1.1.0"
---

# Plug Salus In 5 Minutes: Node.js, Python, Go, and Rust

This cookbook covers the shortest path to wire human authentication (OIDC + Passkeys), backend API token verification, and post-quantum service-to-service calls (`ML-DSA-65` `DPoP` + Google Zanzibar) into a new or existing product.

When `iam-server` is running locally ([60-Second Quickstart](../02-operacao-e-deploy/quickstart-60s-salus-cli-e-hosted-login.md)), you can browse every live endpoint directly in your browser:

- **Interactive API Portal (Zero-CDN):** `http://127.0.0.1:8460/docs`
- **Live OpenAPI 3.1 Specification:** `http://127.0.0.1:8460/openapi.yaml` (or `/api/v1/openapi.yaml`)
- **Complete payloads & troubleshooting reference:** [Practical API Reference: Payloads, Workflows, and Error Troubleshooting](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md)

---

## 1. 30-Second Architecture Map

Your product never stores password hashes, never implements TOTP, and never maintains a shadow identity table. Salus acts as the **Identity Provider (IdP)** and **Policy Decision Point (PDP)**; your application consumes standard tokens and enforces resource permissions as a **Relying Party (RP)** and **Policy Enforcement Point (PEP)**.

```mermaid
flowchart LR
    subgraph Human["1. Human Login (Web / SPA / Mobile)"]
        U["User Browser"] -->|"1. Clicks Sign In"| APP["Your Product (Node / Python / Go / Rust)"]
        APP -->|"2. PKCE S256 Redirect"| HUI["Salus Hosted Login (/t/{slug}/login)"]
        HUI -->|"3. Code -> POST /oauth2/token (Basic Auth)"| APP
    end

    subgraph BackendAPI["2. Protect Your Backend API"]
        CLIENT["Frontend BFF or CLI"] -->|"Authorization: Bearer <at+jwt>"| API["Your API"]
        API -.->|"In-memory Ed25519/EdDSA verify (< 0.3 ms)"| JWKS["GET /t/{slug}/.well-known/jwks.json"]
    end

    subgraph ZeroTrust["3. Auth 2027 Post-Quantum S2S & Zanzibar"]
        AGENT["Worker / Agent / Daemon"] -->|"Authorization: DPoP + DPoP (ML-DSA-65 < 8 KB)"| API
        API -.->|"Offline AKP / RFC 10073 verify (< 0.25 ms Rust / 28.4 us Go)"| PJWKS["GET /t/{slug}/.well-known/pqc-jwks.json"]
        API -->|"POST /authz/check + X-Authz-Zookie (< 2 ms)"| ZANZ["Salus Zanzibar (:8460 REST / :8461 gRPC)"]
    end
```

Pick only the rows your product needs right now:

| Product Requirement | Recommended Integration Path | Credential & Verification Cost |
| :--- | :--- | :--- |
| **1. Human Web / SPA Login** | **Standard OIDC + Hosted Login** (`/t/{slug}/login` and `/t/{slug}/consent`) with `PKCE S256` and `client_secret_basic` | Session in your BFF + 3-part `EdDSA`/`Ed25519` `access_token` (`~640 B`). Zero login UI to build. |
| **2. Protect Your Backend API** | **Offline JWT verification** against `/t/{slug}/.well-known/jwks.json` (rejecting `token_use == "id"`) | `< 0.3 ms` in memory with any standard JWT library (`jose`, `PyJWT`, `go-oidc`, `iam-pqc-sdk`). Zero Salus roundtrips per request. |
| **3. Auth 2027 Post-Quantum S2S & Fine-Grained Permissions** | **`ML-DSA-65` `DPoP`** (`RFC 9449` + `RFC 9964` `AKP`, `< 8 KB`) or **`RFC 10073`** + **Zanzibar `/authz/check`** | Offline PQC verify (`28.4 µs` pure-Go `circl`, `< 0.25 ms` Rust `iam-pqc-sdk`) + ReBAC/ABAC graph check with `X-Authz-Zookie` in `p95 < 2 ms`. |

---

## 2. Step 0 (30 Seconds): Provision Your Application in 1 Command

Create a declarative `my-app-bootstrap.json` manifest defining your tenant (`my-app`), an OIDC web client (`confidential_web`), a post-quantum S2S client (`s2s_pqc_service`), and an initial developer test account:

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

Apply the manifest with `salus bootstrap apply` (idempotent — safe to re-run without creating duplicates):

```bash
set -a && . ./.env && set +a
mkdir -p ./out-creds

salus bootstrap apply \
  --url http://127.0.0.1:8460 \
  --setup-token "${IAM_BOOTSTRAP_SETUP_TOKEN}" \
  --file ./my-app-bootstrap.json \
  --out-creds ./out-creds
```

Terminal output:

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

The two `0600` credential files generated in `./out-creds/` contain every value needed by your services:

1. **`./out-creds/my-app-oidc.env`** (for Web / BFF OIDC):
   ```dotenv
   SALUS_OIDC_ISSUER=http://127.0.0.1:8460/t/my-app
   SALUS_OIDC_DISCOVERY_URL=http://127.0.0.1:8460/t/my-app/.well-known/openid-configuration
   SALUS_OIDC_JWKS_URL=http://127.0.0.1:8460/t/my-app/.well-known/jwks.json
   SALUS_PQC_JWKS_URL=http://127.0.0.1:8460/t/my-app/.well-known/pqc-jwks.json
   SALUS_TENANT_ID=0193d010-4a00-7000-8b11-001122334455
   SALUS_TENANT_SLUG=my-app
   SALUS_OIDC_CLIENT_ID=cli_0193d0104b1270009c01aabbccddeeff
   SALUS_OIDC_CLIENT_SECRET=<one_time_generated_client_secret>
   SALUS_OIDC_REDIRECT_URIS=http://127.0.0.1:3000/auth/callback,http://localhost:3000/auth/callback
   ```
2. **`./out-creds/salus-agent-creds.json`** (for S2S `ML-DSA-65` `DPoP` + initial user password under `provisioned_users[0].initial_password`):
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
     "dpop_jkt_ed25519": "<rfc7638_okp_thumbprint>",
     "dpop_jkt_mldsa65": "<rfc9964_akp_thumbprint>",
     "dpop_jkt_mldsa65_ed25519_sha512": "<rfc10073_thumbprint>"
   }
   ```

---

## 3. Runnable Copy-Paste Integration Recipes (4 Stacks)

### 3.1. Node.js / TypeScript (Hono / Express / Next.js Route Handlers)

Install standard `jose`:

```bash
npm install hono @hono/node-server jose
```

Complete `server.ts` with `PKCE S256` redirect to Hosted Login, `client_secret_basic` code exchange, offline `EdDSA`/`Ed25519` JWT verification middleware, and Zanzibar `/authz/check`:

```typescript
import { createHash, randomBytes } from "node:crypto";
import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { getCookie, setCookie } from "hono/cookie";
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from "jose";

const ISSUER = process.env.SALUS_OIDC_ISSUER!; // e.g. http://127.0.0.1:8460/t/my-app
const TENANT_ID = process.env.SALUS_TENANT_ID!;
const CLIENT_ID = process.env.SALUS_OIDC_CLIENT_ID!;
const CLIENT_SECRET = process.env.SALUS_OIDC_CLIENT_SECRET!;
const REDIRECT_URI = "http://127.0.0.1:3000/auth/callback";
const EXPECTED_AUDIENCE = process.env.SALUS_API_AUDIENCE ?? CLIENT_ID;
const SALUS_BASE_URL = new URL(ISSUER).origin;

// Cached in-memory OKP Ed25519 JWKS fetcher (zero network I/O on steady-state requests)
const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));

function base64Url(buf: Buffer): string {
  return buf.toString("base64url");
}

function basicAuthHeader(clientId: string, clientSecret: string): string {
  const encoded = `${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`;
  return `Basic ${Buffer.from(encoded, "utf8").toString("base64")}`;
}

// 1. Offline access_token verifier (< 0.3 ms; rejects OIDC id_token on API routes)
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

// 2. Google Zanzibar helper (/authz/check with Zookie causal consistency)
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

// Route 1: Redirect browser to Salus Hosted Login with PKCE S256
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

  // If unauthenticated, /oauth2/authorize automatically returns 302 -> /t/my-app/login
  return c.redirect(authorizeUrl.toString(), 302);
});

// Route 2: OIDC Callback — exchange code + code_verifier via client_secret_basic
app.get("/auth/callback", async (c) => {
  const code = c.req.query("code");
  const returnedState = c.req.query("state");
  const saved = JSON.parse(getCookie(c, "oidc_pkce") ?? "{}");

  if (!code || !saved.verifier || returnedState !== saved.state) {
    return c.json({ error: "INVALID_OIDC_CALLBACK" }, 400);
  }

  // Important (RFC 6749 §2.3): when sending Authorization: Basic, do NOT include client_secret in the body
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

// Route 3: API endpoint guarded by offline EdDSA JWT verify + Zanzibar fine-grained check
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

Install the standard packages:

```bash
pip install fastapi uvicorn authlib httpx "pyjwt[crypto]" itsdangerous
```

Complete `app.py` with OIDC login/callback (`PKCE S256`), `Depends(verify_salus_token)` offline `EdDSA` verification against `/.well-known/jwks.json`, and Zanzibar `/authz/check`:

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

ISSUER = os.environ["SALUS_OIDC_ISSUER"].rstrip("/")  # e.g. http://127.0.0.1:8460/t/my-app
TENANT_ID = os.environ["SALUS_TENANT_ID"]
CLIENT_ID = os.environ["SALUS_OIDC_CLIENT_ID"]
CLIENT_SECRET = os.environ["SALUS_OIDC_CLIENT_SECRET"]
EXPECTED_AUDIENCE = os.environ.get("SALUS_API_AUDIENCE", CLIENT_ID)
parsed = urlparse(ISSUER)
SALUS_BASE_URL = f"{parsed.scheme}://{parsed.netloc}"

app = FastAPI(title="My Product FastAPI + Salus IAM")
app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"])

# 1. OIDC client with Discovery + PKCE S256 + client_secret_basic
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

# 2. Local OKP Ed25519 JWKS cache (automatically refreshes on unknown kid rotation)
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

### 3.3. Go (`net/http` / Gin): Standard OIDC + `28.4 µs` Offline `ML-DSA-65` `DPoP` Verifier

This recipe combines both integration flows proven live in **Lastro (`backup-control`)** with `CGO_ENABLED=0`:

1. **Human OIDC Login** via `github.com/coreos/go-oidc/v3/oidc` + `golang.org/x/oauth2` (`PKCE S256` + `nonce`).
2. **Offline Post-Quantum `ML-DSA-65` (`RFC 9964` `AKP`) + `DPoP` (`RFC 9449`)** verification in **`28.4 µs`** using `github.com/cloudflare/circl/sign/mldsa/mldsa65`.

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

// 1. Standard Human OIDC Setup (Discovery + PKCE S256 + client_secret_basic)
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
			Endpoint:     provider.Endpoint(), // AuthStyleAuto sends client_secret_basic
			RedirectURL:  redirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "profile", "email", "myapp:read"},
		},
		Verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
	}, nil
}

// Builds redirect URL to /t/{slug}/oauth2/authorize -> Hosted Login /t/{slug}/login
func (c *OIDCClient) AuthCodeURL(state, nonce, pkceVerifier string) string {
	return c.Config.AuthCodeURL(
		state,
		oauth2.S256ChallengeOption(pkceVerifier),
		oidc.Nonce(nonce),
	)
}

// 2. Offline Post-Quantum RFC 9449 DPoP + RFC 9964 AKP ML-DSA-65 Verifier (28.4 us/op)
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

// ComputeAKPThumbprint computes the RFC 9964 §6 / RFC 7638 JWK thumbprint for ML-DSA-65:
// Base64RawURL(SHA-256('{"alg":"ML-DSA-65","kty":"AKP","pub":"<pub_b64u>"}'))
func ComputeAKPThumbprint(pubB64U string) string {
	canonical := `{"alg":"ML-DSA-65","kty":"AKP","pub":"` + pubB64U + `"}`
	sum := sha256.Sum256([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// VerifyMLDSA65DPoP validates a post-quantum DPoP proof bound to the access_token cnf.jkt claim.
// In production, pass a bounded JTI ring-buffer (e.g. 8,192 slots, 120s TTL) via consumeJTI.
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

### 3.4. Rust / Axum (`iam-pqc-sdk` Zero-DB + `DPoP` + `X-Authz-Zookie` Propagation)

The `iam-pqc-sdk` crate has zero `sqlx` or database dependencies. It verifies every Salus credential modality offline in `< 0.25 ms`:

- 3-part classical JWS (`Ed25519` RFC 9864 / `EdDSA` via `verify_eddsa_oidc_jwt`, covering OIDC and Profile 2 compact `at+jwt` `< 8 KB` with `ML-DSA-65` `DPoP`)
- 3-part post-quantum non-separable composite JWS (**RFC 10073** `MLDSA65-Ed25519-SHA512` via `verify_pqc_access_token`, covering Profile 1 `< 8 KB` with `Ed25519` `DPoP`)
- 3-part pure post-quantum JWS (**RFC 9964 `AKP`** `ML-DSA-65` via `verify_pqc_access_token`)
- 4-part legacy hybrid token (`SovereignHybridPQC`)
- **RFC 9449 `DPoP`** proofs (`Ed25519`, `ML-DSA-65`, and `MLDSA65-Ed25519-SHA512`)

Add to your service's `Cargo.toml`:

```toml
[dependencies]
axum = "0.8"
chrono = "0.4"
iam-pqc-sdk = { git = "https://github.com/eriktonon/salus-iam-auth.git", tag = "v1.1.0" }
kernel-pqc = { git = "https://github.com/eriktonon/salus-iam-auth.git", tag = "v1.1.0" }
```

Complete Axum middleware enforcing `DPoP -> Bearer` downgrade protection and extracting `X-Authz-Zookie`:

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
    /// Cached GET /t/{slug}/.well-known/pqc-jwks.json refreshed in background (e.g. every 5 min)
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
    // For PQC tokens (Profile 1 RFC 10073 / AKP ML-DSA-65); for Profile 2 compact EdDSA use verify_eddsa_oidc_jwt
    let claims = verify_pqc_access_token(raw_token, &verifier.pqc_jwks, &opts)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;
    if claims.token_use.as_deref() == Some("id") {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // When cnf.jkt is present, enforce Authorization: DPoP + valid RFC 9449 proof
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

    // Extract X-Authz-Zookie (if forwarded after a permission mutation) for Zanzibar checks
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

## 4. Next Steps

- Test `curl` calls, inspect every JSON request/response payload, and fix `401`/`403`/`422`/`431` errors in seconds: [Practical API Reference: Payloads, Workflows, and Error Troubleshooting](../06-referencia-api-e-seguranca/referencia-pratica-api-payloads-e-erros.md).
- Model hierarchical RBAC + ReBAC + ABAC permissions in Zanzibar: [Zanzibar: schema, tuples, Check and Zookie](zanzibar-schema-tuples-check-e-zookie.md).
- Review production reference integrations (Lastro, Wally West, and Aegis): [Wally West, Aegis, Lastro and new products](wally-west-aegis-e-novos-produtos.md).
