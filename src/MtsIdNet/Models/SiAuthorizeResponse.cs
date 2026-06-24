using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// The synchronous response to <c>POST /oidc/si-authorize</c>: Mobile ID has accepted the request and
/// will contact the user; the final result arrives asynchronously at the SP's notification endpoint.
/// </summary>
public sealed record SiAuthorizeResponse
{
    /// <summary>The authentication request id assigned by Mobile ID; echoed in the callbacks.</summary>
    [JsonPropertyName("auth_req_id")]
    public string? AuthReqId { get; init; }

    /// <summary>Seconds the authentication request stays valid.</summary>
    [JsonPropertyName("expires_in")]
    public int? ExpiresIn { get; init; }

    /// <summary>The transaction correlation id (matches the request).</summary>
    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }

    /// <summary>
    /// For the seamless (HHE) scenario: the URL the user's browser must be redirected to so the network
    /// can enrich the request with header information. Null for the push/SMS scenario.
    /// </summary>
    [JsonPropertyName("hhe_uri")]
    public string? HheUri { get; init; }
}
