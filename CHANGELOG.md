# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses [SemVer](https://semver.org/).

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
