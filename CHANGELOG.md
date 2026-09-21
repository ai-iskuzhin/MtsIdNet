# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses [SemVer](https://semver.org/).

## [1.1.0] - 2026-09-21

Fixes a production data-loss bug: a completed, billed verification could be discarded over an `amr`
spelling the SDK did not map.

### Fixed
- **`amr = OTP_OK` is now recognised as a completed SMS-OTP leg.** The aggregation gateway sends
  `SMS_OTP` for MTS subscribers but `OTP_OK` for the other operators behind it (observed on Tele2).
  `ParseAmr` threw `MtsIdUnsupportedValueException` on it, which aborted `IdTokenValidator.Validate` for
  an otherwise valid, correctly signed `id_token` — so every Tele2 subscriber who completed the SMS-OTP
  fallback was recorded as a failure.
- **`IdTokenValidator` no longer discards a valid token over an unmapped `amr`.** `amr` is informational
  and the token has already passed signature, `iss`, `aud`, `nonce` and `exp` by the time it is read, so
  an unmapped value now becomes `MtsAmr.Unknown` instead of throwing. `acr` is the trust level, so an
  unmapped value there still fails the `acr_values` check — with the ordinary
  `MtsIdTokenValidationException` rather than an unsupported-value error.

### Added
- `MtsAmr.Unknown` — an `amr` the SDK does not map yet, produced only by the lenient readers.
- `MtsEnum.TryParseAmr` / `MtsEnum.TryParseAcr` — non-throwing readers. `ParseAmr` / `ParseAcr` keep
  throwing, so existing callers are unaffected.
- `IdToken.AcrRaw` / `IdToken.AuthenticationMethodsRaw` — the raw claims as sent, so a new operator value
  can be logged and reported even when it isn't mapped.
- Docs for two SMS-OTP traps that cost real verifications, on `VerifySmsCodeAsync` and in both READMEs:
  `smsotp_endpoint` lives on the *subscriber's* operator, so the client's `HttpClient` may need the
  Минцифры `Russian Trusted Root CA` (MegaFon moved `mobileid.megafon.ru` onto it on 2026-09-17); and the
  OTP session is single-use, so the `404` / `"sms session not found"` after an accepted code is a spent
  session, not a wrong code.

[1.1.0]: https://github.com/ai-iskuzhin/MtsIdNet/releases/tag/v1.1.0

## [1.0.0] - 2026-07-23

First stable release. The SDK has driven the full MTS Mobile ID SI/CIBA flow — including the SMS-OTP
fallback and `id_token` validation — end to end in production, so the API is now considered stable.

### Added
- **Docs for full integrator knowledge** (`docs/mts-id-api.md` + both READMEs): mermaid sequence diagrams
  for the push happy path and the SMS-OTP fallback, and a prominent registration warning — you must
  register `notification_uri`, `sms_otp_notification_uri` **and** the JWKS URL at Mobile ID onboarding;
  `sms_otp_notification_uri` is a *separate* registration, and without it the SMS-OTP fallback notification
  never fires (a non-completed push just expires as `access_denied` / `client timeout`).
- READMEs now recommend the `VerifySmsCodeAsync(MtsSmsOtpNotification, …)` overload (honors the `send`
  template) and document the failure branch (`MtsNotification.IsSuccess` / `Error`) and the
  `X-Mobileid-Request-Id` / `X-Mobileid-Transaction-Id` support headers.

### Changed
- No API changes since `0.1.0-preview.2`; the surface is promoted to stable as-is.

[1.0.0]: https://github.com/ai-iskuzhin/MtsIdNet/releases/tag/v1.0.0

## [0.1.0-preview.2] - 2026-07-21

Surface Mobile ID failure details and support-correlation headers, and honor the operator-specific
SMS-OTP `send` template.

### Added
- `MtsNotification.Error` / `ErrorDescription` — the failure-scenario fields of the result notification,
  so a notification with no `id_token` reports *why* (e.g. `access_denied` / `client timeout`) instead of
  being indistinguishable from any other decline. Plus `JwksUri` / `LeadingKycMatch` (KYC) and an
  `IsSuccess` discriminator.
- `MtsIdApiException.RequestId` / `TransactionId` — the `X-Mobileid-Request-Id` / `X-Mobileid-Transaction-Id`
  response headers (quote them to Mobile ID technical support) — and `RetryCount` from SMS-OTP verify errors.
- `SiAuthorizeResult.RequestId` / `TransactionId` — the same support headers from a successful start.
- `VerifySmsCodeAsync(MtsSmsOtpNotification, string, CancellationToken)` — an overload that submits the
  code by cloning the notification's `send` template and substituting the user's code for the
  `enter_otp_code` placeholder wherever it appears (any depth), then POSTing it — so operator-specific
  `send` shapes work without the caller inspecting them.
- `MtsIdConstants.RequestIdHeader` / `TransactionIdHeader` / `SmsOtpCodePlaceholder`.

### Changed
- `MtsSmsOtpNotification.Send` is now a raw `System.Text.Json.Nodes.JsonNode` (was the fixed
  `MtsSmsOtpSend` record). The `send` block is an arbitrary, operator-specific JSON structure, so it is
  kept verbatim; use the notification overload of `VerifySmsCodeAsync` to fill and submit it.

[0.1.0-preview.2]: https://github.com/ai-iskuzhin/MtsIdNet/releases/tag/v0.1.0-preview.2

## [0.1.0-preview.1] - 2026-06-24

Initial preview.

### Added
- `MtsRequestObjectBuilder` — builds and RS256-signs the `si-authorize` request object.
- `MtsIdClient` — `SiAuthorizeAsync`, `VerifySmsCodeAsync`, `GetJwksAsync` (+ absolute-URI overload),
  `GetOpenIdConfigurationAsync`, `GetPremiumInfoAsync`, `KycMatchAsync`, `BuildPublishedJwks`.
- `IdTokenValidator` — signature (JWKS) + OIDC claim validation (iss, aud/azp, exp, nonce, acr).
- `MtsJsonWebKey` / `MtsJsonWebKeySet` — parse MTS keys and publish the SP key set (`sig` + `enc`).
- Identity & KYC: `PremiumInfo`/`PremiumAddress`, `KycMatchRequest`/`KycMatchResult`/`MtsMatchStatus`,
  with JWE (RSA-OAEP + A256GCM) request/response encryption (net8.0+).
- `MtsOpenIdConfiguration` (discovery) and `MtsKeys.RsaFromPem` (net8.0+ key loading).
- Models for the SI flow: `RequestObjectParameters`, `SiAuthorizeResponse`, `MtsNotification`,
  `MtsSmsOtpNotification`, `IdToken`.
- Typed error model: `MtsIdTransportException`, `MtsIdApiException`, `MtsIdProtocolException`,
  `MtsIdTokenValidationException`, `MtsIdUnsupportedValueException`.
- Fixed-value fields are enums (`MtsAmr`, `MtsAcr`, `MtsMatchStatus`); an unmapped wire value throws
  `MtsIdUnsupportedValueException` linking the issue tracker, instead of a silent `Unknown`.
- README in Russian (default) + English (`README.en.md`).
- Targets `netstandard2.0`, `net8.0`, `net10.0`. Only `System.Text.Json` as a dependency; RS256/JWKS/JWE
  use the in-box `System.Security.Cryptography`. KYC (A256GCM) needs net8.0+.

[0.1.0-preview.1]: https://github.com/ai-iskuzhin/MtsIdNet/releases/tag/v0.1.0-preview.1
