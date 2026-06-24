using System.Text.Json;
using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// The OpenID Connect discovery document (<c>/.well-known/openid-configuration</c>) — primarily for its
/// <see cref="JwksUri"/>. Unmapped fields remain available via <see cref="Raw"/>.
/// </summary>
public sealed record MtsOpenIdConfiguration
{
    /// <summary>The issuer identifier.</summary>
    [JsonPropertyName("issuer")]
    public string? Issuer { get; init; }

    /// <summary>Where the signing/encryption JWKS is published.</summary>
    [JsonPropertyName("jwks_uri")]
    public string? JwksUri { get; init; }

    /// <summary>The authorization endpoint.</summary>
    [JsonPropertyName("authorization_endpoint")]
    public string? AuthorizationEndpoint { get; init; }

    /// <summary>The token endpoint.</summary>
    [JsonPropertyName("token_endpoint")]
    public string? TokenEndpoint { get; init; }

    /// <summary>The userinfo/premiuminfo endpoint.</summary>
    [JsonPropertyName("userinfo_endpoint")]
    public string? UserInfoEndpoint { get; init; }

    /// <summary>Scopes the provider supports.</summary>
    [JsonPropertyName("scopes_supported")]
    public IReadOnlyList<string>? ScopesSupported { get; init; }

    /// <summary>The full discovery document for any field not surfaced above.</summary>
    [JsonExtensionData]
    public IDictionary<string, JsonElement>? Raw { get; init; }
}
