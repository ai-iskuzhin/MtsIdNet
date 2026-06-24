using System.Security.Cryptography;

namespace MtsIdNet;

/// <summary>
/// Configuration for <see cref="MtsIdClient"/> and <see cref="MtsRequestObjectBuilder"/>: the
/// service-provider credentials registered with Mobile ID, the RSA signing key, and the callback URLs.
/// </summary>
public sealed class MtsIdClientOptions
{
    /// <summary>
    /// The service-provider <c>client_id</c> issued by Mobile ID at registration. Used as both
    /// <c>client_id</c> and <c>iss</c> in the request object.
    /// </summary>
    public required string ClientId { get; init; }

    /// <summary>
    /// The RSA private key used to sign the request object (RS256). Only the SDK signs with it; the
    /// matching public key must be published in the SP's JWKS so Mobile ID can verify the signature.
    /// </summary>
    public required RSA SigningKey { get; init; }

    /// <summary>
    /// The key id (<c>kid</c>) placed in the request object header. Must match the <c>kid</c> of the
    /// public key in the SP's published JWKS.
    /// </summary>
    public required string SigningKeyId { get; init; }

    /// <summary>The Mobile ID gateway base URL. Defaults to <see cref="MtsIdConstants.ProductionBaseUrl"/>.</summary>
    public Uri BaseAddress { get; init; } = new(MtsIdConstants.ProductionBaseUrl);

    /// <summary>
    /// The HTTPS URL where Mobile ID asynchronously POSTs the authentication result (the final
    /// notification with the <c>id_token</c>). Must match the value registered with Mobile ID.
    /// </summary>
    public required string NotificationUri { get; init; }

    /// <summary>
    /// Default <c>acr_values</c> (space-separated, priority order) when a request doesn't override it.
    /// See <see cref="MtsIdConstants.AcrValues"/>. Defaults to <c>"2"</c> (standard).
    /// </summary>
    public string DefaultAcrValues { get; init; } = MtsIdConstants.AcrValues.Standard;

    /// <summary>
    /// The RSA private key used to decrypt encrypted KYC (<c>kyc-match-split</c>) responses. Its public
    /// half must be published in the SP's JWKS with <c>"use":"enc"</c>. Required only for KYC; leave null
    /// for plain authentication/identity. KYC encryption (A256GCM) needs .NET 8+.
    /// </summary>
    public RSA? EncryptionKey { get; init; }

    /// <summary>The key id (<c>kid</c>) of the <c>enc</c> key in the SP's published JWKS. Required when <see cref="EncryptionKey"/> is set.</summary>
    public string? EncryptionKeyId { get; init; }

    /// <summary>Clock-skew tolerance allowed when validating id_token <c>exp</c>/<c>iat</c>. Defaults to 60s.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>When true, raw response bodies are captured for diagnostics on failures. Defaults to false.</summary>
    public bool CaptureRawResponseBody { get; init; }
}
