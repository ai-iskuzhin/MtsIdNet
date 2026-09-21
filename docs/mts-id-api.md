# MTS «Мобильный ID» (Mobile ID) — API reference

A distilled, structured reference for the MTS Mobile ID identity API, used as the source of truth for
the `MtsIdNet` SDK. Mobile ID extends the GSMA **Mobile Connect** API and is built on **OAuth 2.0 +
OpenID Connect**. You register to receive a `client_id` and publish your JWKS.

> Service-provider flow diagrams: SI push
> ([64141bab0694472cacfa678e.png](64141bab0694472cacfa678e.png)), seamless / HHE
> ([63510e423eb5ce39722308d9.png](63510e423eb5ce39722308d9.png)).

> `client_secret`/private key let anyone act as you — keep them server-side, never expose them, and
> only send signed requests server-to-server.

## 1. Services & scopes

| Service | Scopes (with `openid`) | Data returned |
|---|---|---|
| Authentication | `mc_authn` | phone number (as `sub` link only) |
| Identity — basic | `mc_identity_basic` | name, birth date, gender, e-mail |
| Identity — standard | `mc_identity_basic_address` | basic + postal address |
| Identity — full | `mc_identity_full` | standard + passport data |
| KYC verification | `mc_kyc_plain` | standard + passport data |

`scope` is always `openid` + exactly one tariff scope, e.g. `"openid mc_authn"`.

## 2. Authentication schemes

- **SI (Server Initiated)** — the user stays on the SP; the SP drives all gateway interaction. **This is
  the supported integration mode.** The SP must publish JWKS.
- **Seamless (HHE)** — no push/SMS; the network confirms the number via HTTP Header Enrichment. Use
  `acr_values=2`; the id_token carries `amr=SEAM_OK`. The SP must be able to redirect the user's browser
  to the enrichment URL (`hhe_uri`).
- **DI (Device Initiated)** — redirect-based; not used here.

Confirmation methods (best-effort, by `acr_values` priority): SIM push → USSD → SMS-OTP. `amr` in the
id_token reports which one completed: `SEAM_OK`, `SIM_OK`, `USSD_OK`, `SMS_OTP` — and `OTP_OK`, which is
how the gateway spells a completed SMS-OTP leg for a non-MTS subscriber (observed on Tele2). Treat
`OTP_OK` and `SMS_OTP` as the same method.

## 3. Base URLs & endpoints

Base (production, and the request-object `aud`): **`https://idgw.mobileid.mts.ru`**

| Method & path | Purpose |
|---|---|
| `POST /oidc/si-authorize` | Start server-initiated authentication (send the signed request object). |
| `GET  /oidc/jwks` | MTS public keys to verify the `id_token`. |
| `GET  /.well-known/openid-configuration` | OIDC discovery (contains `jwks_uri`). |
| `POST /oidc/premiuminfo` | Fetch identity/premium data with the access token. |
| `POST {smsotp_endpoint}` | Submit the user's SMS code (dynamic URL from the SMS-OTP notification). |
| `GET  {hhe_uri}` | Seamless header-enrichment redirect target. |

**SP-hosted callbacks** (registered with Mobile ID; it calls them with
`Authorization: bearer {client_notification_token}` — verify it):

| Endpoint | Purpose |
|---|---|
| `notification_uri` | Final result: `{ auth_req_id, access_token, token_type, id_token, expires_in, correlation_id }`. Respond `204`. |
| `sms_otp_notification_uri` | SMS fallback: `{ auth_req_id, smsotp_endpoint, correlation_id, send: { verify_code } }`. Respond `200`. |

> ⚠️ **Register all three SP URLs at Mobile ID onboarding** — `notification_uri`, `sms_otp_notification_uri`,
> and the JWKS URL. `sms_otp_notification_uri` is a **separate registration** — it is *not* derived from
> `notification_uri` and *not* sent per request (the SDK's `MtsIdClientOptions` has only `NotificationUri`).
> **If it isn't registered, the SMS-OTP fallback notification never arrives**: a push the user doesn't
> complete simply expires as `access_denied` / `client timeout`, with no fallback and no error at your
> `sms_otp_notification_uri`. This is the single most common integration mistake — verify all three URLs are
> registered before debugging anything else.

## 4. SI flow (push, with SMS fallback)

1. User enters their phone on the SP.
2. SP → `POST /oidc/si-authorize` with the **signed request object** (§5).
3. Mobile ID fetches the SP's `sig` public key (JWKS) and verifies the request signature.
4. Mobile ID responds `{ auth_req_id, expires_in, correlation_id }`.
5. Mobile ID pushes a confirmation to the user (SIM push); user approves.
6. **If push fails →** Mobile ID sends an SMS and POSTs `sms_otp_notification_uri`; SP collects the code
   and `POST {smsotp_endpoint} { "verify_code": "8492" }`.
7. Mobile ID POSTs `notification_uri` with the `id_token`.
8. SP validates the `id_token` (§6), reads `sub`, links it to the user, responds `204`.

**Push happy path:**

```mermaid
sequenceDiagram
    autonumber
    participant U as User (device)
    participant SP as Your backend (SP)
    participant MID as Mobile ID gateway
    SP->>MID: POST /oidc/si-authorize (signed request object)
    MID->>SP: GET your JWKS (verify request signature)
    MID-->>SP: 200 { auth_req_id, expires_in, correlation_id }
    MID->>U: SIM push — approve on device
    U-->>MID: approves
    MID->>SP: POST notification_uri { id_token, access_token, ... }
    Note over SP: validate id_token (JWKS · iss · aud · nonce · acr) → read sub
    SP-->>MID: 204
```

**SMS-OTP fallback** (push unavailable / MVNO / not completed):

```mermaid
sequenceDiagram
    autonumber
    participant U as User
    participant SP as Your backend (SP)
    participant MID as Mobile ID gateway
    SP->>MID: POST /oidc/si-authorize (signed request object)
    MID-->>SP: 200 { auth_req_id, expires_in }
    MID->>U: SMS with a one-time code
    MID->>SP: POST sms_otp_notification_uri { smsotp_endpoint, send, ... }
    Note over SP: store smsotp_endpoint (auth: bearer client_notification_token)
    U->>SP: enters the SMS code
    SP->>MID: POST {smsotp_endpoint} { verify_code }
    MID-->>SP: 200 (accepted)
    MID->>SP: POST notification_uri { id_token, ... }
    SP-->>MID: 204
```

> **`smsotp_endpoint` is a host on the subscriber's own operator**, not the Mobile ID base address —
> `idgw.mobileid.mts.ru`, `m-c.t2.ru`, `mobileid.megafon.ru`, `aggrmobileid.beeline.ru` have all been
> observed. Two things follow. **(1) TLS:** they are not all on public CAs — MegaFon moved
> `mobileid.megafon.ru` onto the Минцифры `Russian Trusted Root CA` on 2026-09-17, so a host without the
> Russian roots gets `UntrustedRoot` on exactly the request where the user has already typed a correct
> code. Trust that root on the `HttpClient` behind `MtsIdClient` (scoped there, not machine-wide).
> **(2) One shot:** once a code is accepted the endpoint is gone — a resubmission returns `404`
> `invalid_request` / `"sms session not found"`. That is a spent session, not a wrong code; do not charge
> the user an attempt for it.

**Failure** — a result notification with **no `id_token`** is a decline/timeout/error, not a success:
`{ auth_req_id, error, error_description, correlation_id }` (e.g. `access_denied` / `client timeout`). Use
`MtsNotification.IsSuccess` to branch, and read `Error` / `ErrorDescription` for the reason. For support
tickets, quote the `X-Mobileid-Request-Id` / `X-Mobileid-Transaction-Id` response headers — surfaced on
`SiAuthorizeResult` and on `MtsIdApiException`.

Seamless variant: set `acr_values=2`, get back `hhe_uri`, redirect the user there; the rest is identical
and `amr=SEAM_OK`.

## 5. The request object (`request` parameter)

A compact **JWT signed RS256 with the SP's private key**; `kid` matches the SP's published JWKS key.
Header: `{ "alg": "RS256", "kid": "<kid>", "typ": "JWT" }`. Payload claims:

| Claim | Required | Value |
|---|---|---|
| `response_type` | yes | `mc_si_async_code` (only value) |
| `client_id` | yes | SP client id |
| `scope` | yes | `openid` + tariff scope (matches the outer request) |
| `version` | yes | `mc_si_r2_v1.0` (only value) |
| `nonce` | yes | unique per request (UUID4 recommended, ≤255); echoed in id_token |
| `login_hint` | yes | `MSISDN:79123456789` or `ENCR_MSISDN:<base64url>` |
| `acr_values` | yes | priority list: `2` (seamless/push/USSD/SMS), `3` (push-PIN) |
| `iss` | yes | = `client_id` |
| `aud` | yes | `https://idgw.mobileid.mts.ru` |
| `notification_uri` | yes | SP HTTPS result endpoint (must match registration) |
| `client_notification_token` | yes | bearer token MTS presents on callbacks |
| `correlation_id` | no | end-to-end transaction id (UUID4, ≤255) |

The **outer** `/si-authorize` body repeats `{ client_id, response_type, scope, request, correlation_id }`.

## 6. The id_token & its validation

A JWT signed by MTS (`alg=RS256`, `kid`, `typ=JWT`). Key payload claims: `sub` (stable subscriber id),
`iss` (`https://idgw.mobileid.mts.ru`), `aud` (client id), `azp`, `nonce`, `acr`, `amr`, `exp`, `iat`,
`auth_time`, `at_hash`, `hashed_login_hint`, `displayed_data`.

**Validate before trusting it:**

1. Fetch the MTS `sig` key from `/oidc/jwks` (or `jwks_uri` in discovery) by the token's `kid`; verify
   the RS256 signature.
2. `iss` equals the Mobile ID base URL.
3. `aud` contains your `client_id`; if `aud` is an array and `azp` is present, `azp == client_id`.
4. Current time `< exp`.
5. `nonce` equals the request's `nonce`.
6. `acr` is one of the requested `acr_values`.
7. If using the `access_token`: `at_hash` = base64url(first half of SHA-256 of the access token).

**Link `sub`** (not the phone number) to the user's account — MTS rotates `sub` if the number changes
owner.

## 7. Identity (premiuminfo) & verification (kyc-match-split)

Both reuse the SI flow above; the `scope` selects the tariff, and the result notification carries an
`access_token` to call the data endpoint.

### 7.1 premiuminfo — identity data

`POST /oidc/premiuminfo` with `Authorization: Bearer {access_token}`. Returns the user's identity claims
for the granted scope (`mc_identity_basic` → name/birthdate/gender/email; `…_basic_address` adds the OIDC
`address`; `…_full` adds passport data). Field names follow the OIDC standard claims.

### 7.2 kyc-match-split — data verification

Scope `mc_kyc_plain`. The SP publishes **two** keys — `sig` (request signing) and `enc` (decrypting the
KYC response). The result notification additionally contains `jwks_uri` pointing at the **operator's**
keys (its `enc` key, `alg=RSA-OAEP`).

1. Take the operator's `enc` key from `jwks_uri`.
2. JWE-encrypt the data body — `{ given_name, middle_name, family_name, birthdate, email }` — with
   `alg=RSA-OAEP`, `enc=A256GCM`.
3. `POST /oidc/kyc-match-split`, `Authorization: Bearer {access_token}`, `Content-Type: application/jwt`,
   body = the compact JWE.
4. The response is `Content-Type: application/jwt` (a JWE encrypted with the SP's `enc` key) plus an
   `X-Claims` header. Decrypt it with the SP's `enc` private key.
5. Body: `{ sub, given_name_match, family_name_match, … }`. Per-field status:

   | Status | Meaning |
   |---|---|
   | `Y` | matched |
   | `N-NA` | no match — operator has no such data |
   | `N-AV` | no match — data available but differs |
   | `N-AD` | no match — data available but access denied (user/operator policy) |

## 8. Errors

OAuth2-style: HTTP status + `{ "error": "...", "error_description": "..." }`. Common: `400 invalid_request`
for a missing/invalid `notification_uri`, `client_notification_token`, malformed/invalid request
signature, etc.

---

*Distilled from the MTS Mobile ID API documentation. See the upstream portal for the authoritative
contract, identity/KYC data schemas, and `premiuminfo` response fields.*
