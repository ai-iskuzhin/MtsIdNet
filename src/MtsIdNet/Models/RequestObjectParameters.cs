namespace MtsIdNet;

/// <summary>
/// The per-authentication inputs that go into the signed request object for <c>/oidc/si-authorize</c>.
/// The fixed claims (<c>client_id</c>, <c>iss</c>, <c>aud</c>, <c>response_type</c>, <c>version</c>,
/// <c>notification_uri</c>) come from <see cref="MtsIdClientOptions"/>; these are the ones that vary
/// per request.
/// </summary>
public sealed record RequestObjectParameters
{
    /// <summary>
    /// Space-separated scopes. Must contain <c>openid</c> plus one tariff scope (e.g.
    /// <c>"openid mc_authn"</c>). See <see cref="MtsIdConstants.Scopes"/>.
    /// </summary>
    public required string Scope { get; init; }

    /// <summary>
    /// The end user's MSISDN as a login hint: either <c>"MSISDN:79123456789"</c> or
    /// <c>"ENCR_MSISDN:&lt;base64url&gt;"</c>. Use <see cref="ForMsisdn"/> to format a plain number.
    /// </summary>
    public required string LoginHint { get; init; }

    /// <summary>
    /// Bearer token Mobile ID will present (as <c>Authorization: bearer</c>) when calling the SP's
    /// notification endpoints. The SP must verify it on every callback.
    /// </summary>
    public required string ClientNotificationToken { get; init; }

    /// <summary>
    /// Nonce binding this request to its id_token (validated on the way back). A UUID is generated when null.
    /// </summary>
    public string? Nonce { get; init; }

    /// <summary>Overrides <see cref="MtsIdClientOptions.DefaultAcrValues"/> for this request when non-empty (priority order).</summary>
    public IReadOnlyList<MtsAcr>? AcrValues { get; init; }

    /// <summary>End-to-end correlation id echoed across all requests/responses of the transaction. A UUID is generated when null.</summary>
    public string? CorrelationId { get; init; }

    /// <summary>Formats a plain E.164/national MSISDN as a <c>"MSISDN:&lt;number&gt;"</c> login hint (digits only).</summary>
    public static string ForMsisdn(string msisdn) =>
        "MSISDN:" + new string((msisdn ?? string.Empty).Where(char.IsDigit).ToArray());
}
