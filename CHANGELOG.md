# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses [SemVer](https://semver.org/).

## [0.1.0-preview.1] - 2026-06-24

Initial preview.

### Added
- `MtsRequestObjectBuilder` — builds and RS256-signs the `si-authorize` request object.
- `MtsIdClient` — `SiAuthorizeAsync`, `VerifySmsCodeAsync`, `GetJwksAsync`, `BuildPublishedJwks`.
- `IdTokenValidator` — signature (JWKS) + OIDC claim validation (iss, aud/azp, exp, nonce, acr).
- `MtsJsonWebKey` / `MtsJsonWebKeySet` — parse MTS keys and publish the SP key set.
- Models for the SI flow: `RequestObjectParameters`, `SiAuthorizeResponse`, `MtsNotification`,
  `MtsSmsOtpNotification`, `IdToken`.
- Typed error model: `MtsIdTransportException`, `MtsIdApiException`, `MtsIdProtocolException`,
  `MtsIdTokenValidationException`.
- Targets `netstandard2.0`, `net8.0`, `net10.0`. Only `System.Text.Json` as a dependency; RS256/JWKS
  use the in-box `System.Security.Cryptography`.

[0.1.0-preview.1]: https://github.com/ai-iskuzhin/MtsIdNet/releases/tag/v0.1.0-preview.1
