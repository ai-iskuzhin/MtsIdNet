<table>
  <tr>
    <td width="170" align="center" valign="middle">
      <img src="https://raw.githubusercontent.com/ai-iskuzhin/MtsIdNet/main/assets/icon.png" width="140" alt="MtsIdNet logo" />
    </td>
    <td valign="middle">
      <h1>MtsIdNet</h1>
      <p><em>Читать на <a href="./README.md">русском</a>.</em></p>
      <p>.NET SDK for the <strong>MTS «Мобильный ID» (Mobile ID)</strong> OIDC/OAuth2 identity API — build the signed <code>si-authorize</code> request object, publish your JWKS, drive the server-initiated (CIBA) authentication flow, handle SMS-OTP and result notifications, validate the <code>id_token</code>, fetch identity data (<code>premiuminfo</code>), and verify it (<code>kyc-match-split</code>).</p>
      <p>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/ci.yml"><img src="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/release.yml"><img src="https://github.com/ai-iskuzhin/MtsIdNet/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
        <a href="https://github.com/ai-iskuzhin/MtsIdNet/blob/main/LICENSE"><img src="https://img.shields.io/github/license/ai-iskuzhin/MtsIdNet?style=flat-square" alt="License" /></a>
        <a href="https://dotnet.microsoft.com/"><img src="https://img.shields.io/badge/targets-netstandard2.0%20%7C%20net8.0%20%7C%20net10.0-512BD4?logo=dotnet&amp;style=flat-square" alt="Targets" /></a>
      </p>
      <p>
        <a href="https://www.nuget.org/packages/MtsIdNet"><img src="https://img.shields.io/nuget/v/MtsIdNet?logo=nuget&amp;style=flat-square" alt="NuGet version" /></a>
        <a href="https://www.nuget.org/packages/MtsIdNet"><img src="https://img.shields.io/nuget/dt/MtsIdNet?style=flat-square" alt="NuGet downloads" /></a>
      </p>
    </td>
  </tr>
</table>

The only dependency is `System.Text.Json`; RS256 sign/verify, JWKS, and JWE (KYC) use the in-box `System.Security.Cryptography`, so there is **no `Microsoft.IdentityModel` chain**.

## Install

```bash
dotnet add package MtsIdNet
```

## How the flow works

Mobile ID's authentication is **server-initiated (SI / CIBA)**: your backend talks to the gateway and the user stays on your site. Two asynchronous callbacks **you host** are called back by Mobile ID:

1. You build a **signed request object** (RS256 JWT) and POST it to `/oidc/si-authorize`.
2. Mobile ID verifies the signature against **your published JWKS**, then pushes a confirmation (or SMS) to the user.
3. On SMS fallback, Mobile ID POSTs your `sms_otp_notification_uri`; you collect the code and submit it to the dynamic verify endpoint.
4. On success, Mobile ID POSTs your `notification_uri` with an **`id_token`**; you validate it and read `sub`.

> ⚠️ **Register all three of your URLs at Mobile ID onboarding** — `notification_uri`,
> `sms_otp_notification_uri`, and the JWKS URL. `sms_otp_notification_uri` is a **separate registration**
> (not derived from `notification_uri`, not sent per request — `MtsIdClientOptions` has only
> `NotificationUri`). **If it isn't registered, the SMS-OTP fallback notification never arrives:** a push the
> user doesn't complete simply expires as `access_denied` / `client timeout`, with no fallback. This is the
> single most common integration mistake. Full flow + diagrams: [`docs/mts-id-api.md`](./docs/mts-id-api.md).

## Quick start

### 1. Configure

```csharp
using System.Security.Cryptography;
using MtsIdNet;

var signingKey = MtsKeys.RsaFromPem(File.ReadAllText("sp-private.pem")); // net8.0+

var options = new MtsIdClientOptions
{
    ClientId = "mts_test_service",            // issued at registration
    SigningKey = signingKey,
    SigningKeyId = "rsa_kid",                  // must match the kid in your JWKS
    NotificationUri = "https://service-provider.io/notification_uri/",
    // BaseAddress defaults to https://idgw.mobileid.mts.ru
    // EncryptionKey / EncryptionKeyId — only for KYC (see below)
};

var client = new MtsIdClient(httpClient, options);
```

### 2. Publish your JWKS

```csharp
string jwksJson = client.BuildPublishedJwks().ToJson();
```

### 3. Start authentication

```csharp
var result = await client.SiAuthorizeAsync(new RequestObjectParameters
{
    Scope = $"{MtsIdConstants.Scopes.OpenId} {MtsIdConstants.Scopes.Authn}",
    LoginHint = RequestObjectParameters.ForMsisdn("+7 915 000 00 00"),
    ClientNotificationToken = Guid.NewGuid().ToString(),
});
// Persist by auth_req_id: result.Request.Nonce / CorrelationId / AcrValues / Scope, result.Response.*
```

### 4. SMS-OTP fallback (optional)

```csharp
var sms = JsonSerializer.Deserialize<MtsSmsOtpNotification>(requestBody)!;
// The notification overload honors the `send` template (the code field name can vary by operator):
await client.VerifySmsCodeAsync(sms, userEnteredCode);
```

### 5. Result notification & id_token validation

```csharp
var note = JsonSerializer.Deserialize<MtsNotification>(requestBody)!;
var jwks = await client.GetJwksAsync();   // cache this
var idToken = IdTokenValidator.Validate(note.IdToken!, jwks, new IdTokenValidationParameters
{
    ExpectedIssuer = client.Issuer,
    ExpectedClientId = options.ClientId,
    ExpectedNonce = storedNonceForAuthReqId,
    ExpectedAcrValues = storedAcrValuesForAuthReqId,
});
// Link idToken.Subject (sub) — never the phone number.
```

## Identity data — premiuminfo

```csharp
PremiumInfo info = await client.GetPremiumInfoAsync(note.AccessToken!);
// info.GivenName, info.FamilyName, info.Birthdate, info.Email, info.Address, info.Raw
```

## Verification — kyc-match-split (requires .NET 8+)

Verify user data against the operator (scope `mc_kyc_plain`). The request is JWE-encrypted with the operator's `enc` key (from `jwks_uri` in the KYC notification); the response is decrypted with your `EncryptionKey`:

```csharp
var operatorJwks = await client.GetJwksAsync(new Uri(kycNotification.JwksUri!));
KycMatchResult match = await client.KycMatchAsync(note.AccessToken!, new KycMatchRequest
{
    GivenName = "ИВАН", MiddleName = "ИВАНОВИЧ", FamilyName = "ИВАНОВ", Birthdate = "1995-11-28",
}, operatorJwks);
// match.GivenName == MtsMatchStatus.Match, match.Birthdate == MtsMatchStatus.NotMatchAvailable, …
```

> JWE `A256GCM` needs `System.Security.Cryptography.AesGcm` (net8.0+). On netstandard2.0 the KYC methods throw `PlatformNotSupportedException`.

## Error model

All errors derive from `MtsIdException`: `MtsIdTransportException`, `MtsIdApiException`
(`Error`/`ErrorDescription`/`StatusCode`), `MtsIdProtocolException`, `MtsIdTokenValidationException`.

Fixed-value fields (`amr`, `acr`, KYC match statuses) are modeled as **enums**; `MtsEnum.Parse*` throws
`MtsIdUnsupportedValueException` on an unmapped value (rather than returning a silent `Unknown`), and its
message links the issue tracker so the new value can be reported.

id_token validation is the exception. `IdTokenValidator` reads `amr` leniently: an unmapped value becomes
`MtsAmr.Unknown` and the wire string is kept in `IdToken.AuthenticationMethodsRaw`. `amr` only reports
*which* confirmation method completed, and by then the token has already passed signature, `iss`, `aud`,
`nonce` and `exp` — a new operator string must not cost a completed (and billed) verification. `acr` is
the trust level, so an unmapped value there still fails the `acr_values` check.

### SMS-OTP notes (production-relevant)

- **`amr = OTP_OK`.** The aggregation gateway reports a completed SMS-OTP leg as `SMS_OTP` for MTS
  subscribers and as `OTP_OK` for the other operators behind it (observed on Tele2). Both map to
  `MtsAmr.SmsOtp`.
- **Operator TLS.** `smsotp_endpoint` points at the *subscriber's own operator* (`m-c.t2.ru`,
  `mobileid.megafon.ru`, `aggrmobileid.beeline.ru`, …), not at the Mobile ID base address. On 2026-09-17
  MegaFon moved `mobileid.megafon.ru` onto the Минцифры `Russian Trusted Root CA`: an environment without
  the Russian roots fails with `UntrustedRoot` → `MtsIdTransportException`, on the one request where the
  user has already typed a correct code. Add that root as an extra trust anchor **for the `HttpClient` you
  build `MtsIdClient` with**, not for the whole machine.
- **The OTP session is single-use.** After an accepted code, a resubmission answers `404`
  `invalid_request` / "sms session not found" (`MtsIdApiException`). That is a dead session, not a wrong
  code — do not spend one of the user's attempts on it.

## Targets

`netstandard2.0` (.NET Framework 4.6.1+ / .NET Core 2.0+), `net8.0`, `net10.0`. On `netstandard2.0` load
RSA via `RSAParameters` (`MtsKeys.RsaFromPem` and KYC are net8.0+).

## License

MIT — see [LICENSE](./LICENSE).
