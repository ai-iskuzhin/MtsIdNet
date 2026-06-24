namespace MtsIdNet;

using MtsIdNet.Crypto;

/// <summary>The signed request object plus the values needed later to validate the id_token it produces.</summary>
public sealed record BuiltRequestObject
{
    /// <summary>The signed RS256 JWT to send as the <c>request</c> parameter of <c>/oidc/si-authorize</c>.</summary>
    public required string RequestJwt { get; init; }

    /// <summary>The <c>nonce</c> embedded in the request — persist it to validate the returned id_token.</summary>
    public required string Nonce { get; init; }

    /// <summary>The <c>correlation_id</c> for this transaction — sent on <c>/si-authorize</c> and echoed in callbacks.</summary>
    public required string CorrelationId { get; init; }

    /// <summary>The <c>acr_values</c> requested — used to check the id_token's <c>acr</c> is one of them.</summary>
    public required IReadOnlyList<MtsAcr> AcrValues { get; init; }

    /// <summary>The <c>scope</c> requested.</summary>
    public required string Scope { get; init; }
}

/// <summary>
/// Builds and RS256-signs the request object for the server-initiated flow (spec: <c>si-authorize</c> →
/// "Формирование request"). The matching public key must be published in the SP's JWKS so Mobile ID can
/// verify the signature.
/// </summary>
public sealed class MtsRequestObjectBuilder
{
    private readonly MtsIdClientOptions _options;
    private readonly string _audience;

    /// <summary>Creates a builder bound to the given client options.</summary>
    /// <param name="options">The service-provider configuration (client id, signing key, notification uri).</param>
    public MtsRequestObjectBuilder(MtsIdClientOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        // aud is the bare Mobile ID base URL with no trailing slash (e.g. https://idgw.mobileid.mts.ru).
        _audience = options.BaseAddress.GetLeftPart(UriPartial.Authority);
    }

    /// <summary>Builds the signed request object from the per-request <paramref name="parameters"/>.</summary>
    public BuiltRequestObject Build(RequestObjectParameters parameters)
    {
        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        if (string.IsNullOrWhiteSpace(parameters.Scope))
        {
            throw new ArgumentException("Scope is required (must contain 'openid').", nameof(parameters));
        }

        if (string.IsNullOrWhiteSpace(parameters.LoginHint))
        {
            throw new ArgumentException("LoginHint is required (e.g. 'MSISDN:79123456789').", nameof(parameters));
        }

        if (string.IsNullOrWhiteSpace(parameters.ClientNotificationToken))
        {
            throw new ArgumentException("ClientNotificationToken is required.", nameof(parameters));
        }

        var nonce = string.IsNullOrWhiteSpace(parameters.Nonce) ? Guid.NewGuid().ToString() : parameters.Nonce!;
        var correlationId = string.IsNullOrWhiteSpace(parameters.CorrelationId) ? Guid.NewGuid().ToString() : parameters.CorrelationId!;
        var acrValues = parameters.AcrValues is { Count: > 0 } ? parameters.AcrValues : _options.DefaultAcrValues;

        var payload = new Dictionary<string, object?>
        {
            ["response_type"] = MtsIdConstants.ResponseType,
            ["client_id"] = _options.ClientId,
            ["scope"] = parameters.Scope,
            ["version"] = MtsIdConstants.Version,
            ["nonce"] = nonce,
            ["login_hint"] = parameters.LoginHint,
            ["acr_values"] = MtsEnum.ToWire(acrValues),
            ["iss"] = _options.ClientId,
            ["aud"] = _audience,
            ["notification_uri"] = _options.NotificationUri,
            ["client_notification_token"] = parameters.ClientNotificationToken,
            ["correlation_id"] = correlationId
        };

        var jwt = Jose.SignRs256(payload, _options.SigningKeyId, _options.SigningKey);

        return new BuiltRequestObject
        {
            RequestJwt = jwt,
            Nonce = nonce,
            CorrelationId = correlationId,
            AcrValues = acrValues,
            Scope = parameters.Scope
        };
    }
}
