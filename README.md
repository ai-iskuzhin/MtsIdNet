<h1>MtsIdNet</h1>

<p>Dependency-light .NET SDK for the <strong>MTS «Мобильный ID» (Mobile ID)</strong> OIDC/OAuth2 identity API — build the signed <code>si-authorize</code> request object, publish your JWKS, drive the server-initiated (CIBA) authentication flow, handle SMS-OTP and result notifications, and validate the <code>id_token</code>.</p>

<p>
  <img src="https://img.shields.io/badge/targets-netstandard2.0%20%7C%20net8.0%20%7C%20net10.0-512BD4?logo=dotnet&style=flat-square" alt="Targets" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License" />
</p>

Only dependency is `System.Text.Json`; RS256 signing/verification and JWKS use the in-box `System.Security.Cryptography`, so there is **no `Microsoft.IdentityModel` chain** to pull in.

## Install

```bash
dotnet add package MtsIdNet
```

## How the flow works

Mobile ID's "Аутентификация" is **server-initiated (SI / CIBA)**: your backend talks to the gateway and the user stays on your site. There are two asynchronous callbacks **you host** and Mobile ID calls back:

1. You build a **signed request object** (RS256 JWT) and POST it to `/oidc/si-authorize`.
2. Mobile ID verifies the signature against **your published JWKS**, then pushes a confirmation (or SMS) to the user.
3. If it falls back to SMS, Mobile ID POSTs your `sms_otp_notification_uri`; you collect the code and submit it to the dynamic verify endpoint.
4. On success Mobile ID POSTs your `notification_uri` with an **`id_token`**; you validate it and read `sub`.

## Quick start

### 1. Configure (once)

```csharp
using System.Security.Cryptography;
using MtsIdNet;

// Your RS256 key pair. Load the private key however you store it (PEM on net8.0+ shown).
var signingKey = RSA.Create();
signingKey.ImportFromPem(File.ReadAllText("sp-private.pem"));

var options = new MtsIdClientOptions
{
    ClientId = "mts_test_service",            // issued by Mobile ID
    SigningKey = signingKey,
    SigningKeyId = "rsa_kid",                  // must match the kid in your published JWKS
    NotificationUri = "https://service-provider.io/notification_uri/",
    // BaseAddress defaults to https://idgw.mobileid.mts.ru
};

var client = new MtsIdClient(httpClient, options);
```

### 2. Publish your JWKS

Expose this JSON at the JWKS URL you registered with Mobile ID so it can verify your request object:

```csharp
string jwksJson = client.BuildPublishedJwks().ToJson();
// -> { "keys": [ { "kty":"RSA","use":"sig","alg":"RS256","kid":"rsa_kid","n":"…","e":"AQAB" } ] }
```

### 3. Start authentication

```csharp
var result = await client.SiAuthorizeAsync(new RequestObjectParameters
{
    Scope = $"{MtsIdConstants.Scopes.OpenId} {MtsIdConstants.Scopes.Authn}",
    LoginHint = RequestObjectParameters.ForMsisdn("+7 915 000 00 00"),
    ClientNotificationToken = Guid.NewGuid().ToString(),   // verify this bearer on your callbacks
});

// Persist these by auth_req_id — you need them to validate the id_token later:
//   result.Request.Nonce, result.Request.CorrelationId, result.Request.AcrValues, result.Request.Scope
//   result.Response.AuthReqId, result.Response.ExpiresIn
```

### 4. (Optional) SMS-OTP fallback

When Mobile ID POSTs your `sms_otp_notification_uri`, parse it and submit the user's code:

```csharp
var sms = JsonSerializer.Deserialize<MtsSmsOtpNotification>(requestBody)!;
await client.VerifySmsCodeAsync(sms.SmsOtpEndpoint!, userEnteredCode);
```

### 5. Handle the result notification & validate the id_token

When Mobile ID POSTs your `notification_uri` (`Authorization: bearer {client_notification_token}` — verify it):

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

// Link idToken.Subject (sub) to your user account — never the phone number.
```

## Error model

All errors derive from `MtsIdException`:

- `MtsIdTransportException` — network/TLS/timeout, no usable response.
- `MtsIdApiException` — an OAuth2 error from the gateway (`Error`, `ErrorDescription`, `StatusCode`).
- `MtsIdProtocolException` — a response that couldn't be parsed.
- `MtsIdTokenValidationException` — the id_token failed signature or claim validation.

## Targets

`netstandard2.0` (covers .NET Framework 4.6.1+ and .NET Core 2.0+), `net8.0`, `net10.0`. On `netstandard2.0`, load your RSA key via `ImportParameters`/a PEM parser of your choice (`RSA.ImportFromPem` is net5.0+).

## License

MIT — see [LICENSE](./LICENSE).
