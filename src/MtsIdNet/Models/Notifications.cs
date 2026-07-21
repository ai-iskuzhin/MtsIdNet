using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// The final result notification Mobile ID POSTs to the SP's <c>notification_uri</c> when authentication
/// completes. On success it carries the <c>id_token</c> (validate it before trusting
/// <see cref="IdToken.Subject"/>); on failure it carries <see cref="Error"/> /
/// <see cref="ErrorDescription"/> and no token. Use <see cref="IsSuccess"/> to tell them apart. The
/// request is authorized with <c>Authorization: bearer {client_notification_token}</c> — verify it.
/// </summary>
public sealed record MtsNotification
{
    /// <summary>The authentication request id (matches the <c>/si-authorize</c> response).</summary>
    [JsonPropertyName("auth_req_id")]
    public string? AuthReqId { get; init; }

    /// <summary>An opaque access token (usable, for example, with <c>/oidc/premiuminfo</c>). Success only.</summary>
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; init; }

    /// <summary>Token type, typically <c>Bearer</c>. Success only.</summary>
    [JsonPropertyName("token_type")]
    public string? TokenType { get; init; }

    /// <summary>The OIDC id_token as a signed JWT. Validate with <see cref="IdTokenValidator"/>. Success only.</summary>
    [JsonPropertyName("id_token")]
    public string? IdToken { get; init; }

    /// <summary>Lifetime of the access token in seconds. Success only.</summary>
    [JsonPropertyName("expires_in")]
    public int? ExpiresIn { get; init; }

    /// <summary>
    /// On a failure notification, the OAuth2 error category — e.g. <c>access_denied</c>
    /// (<c>client timeout</c>, <c>the client cancelled the authentication</c>, …) or <c>server_error</c>.
    /// Null on a success notification.
    /// </summary>
    [JsonPropertyName("error")]
    public string? Error { get; init; }

    /// <summary>On a failure notification, the human-readable reason. Null on success.</summary>
    [JsonPropertyName("error_description")]
    public string? ErrorDescription { get; init; }

    /// <summary>
    /// Optional: a dynamic HTTPS JWKS URL holding the operator's <c>enc</c> key for data verification,
    /// present when the scenario allows KYC. Fetch it with <see cref="MtsIdClient.GetJwksAsync(Uri, CancellationToken)"/>.
    /// </summary>
    [JsonPropertyName("jwks_uri")]
    public string? JwksUri { get; init; }

    /// <summary>Optional: <c>true</c> when a successful KYC match is required before calling <c>/premiuminfo</c>.</summary>
    [JsonPropertyName("leading_kyc_match")]
    public bool? LeadingKycMatch { get; init; }

    /// <summary>The transaction correlation id.</summary>
    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }

    /// <summary>
    /// <c>true</c> when this is a success notification (an <see cref="IdToken"/> is present and no
    /// <see cref="Error"/>); <c>false</c> for a failure notification — read <see cref="Error"/> /
    /// <see cref="ErrorDescription"/> for the reason.
    /// </summary>
    [JsonIgnore]
    public bool IsSuccess => Error is null && !string.IsNullOrEmpty(IdToken);
}

/// <summary>
/// The SMS-OTP notification Mobile ID POSTs to the SP's <c>sms_otp_notification_uri</c> when it falls back
/// to an SMS code: the SP must prompt the user for the code and submit it to <see cref="SmsOtpEndpoint"/>.
/// </summary>
public sealed record MtsSmsOtpNotification
{
    /// <summary>The authentication request id.</summary>
    [JsonPropertyName("auth_req_id")]
    public string? AuthReqId { get; init; }

    /// <summary>
    /// The dynamic HTTPS URL to POST the user-entered code to (see
    /// <see cref="MtsIdClient.VerifySmsCodeAsync(MtsSmsOtpNotification, string, System.Threading.CancellationToken)"/>).
    /// </summary>
    [JsonPropertyName("smsotp_endpoint")]
    public string? SmsOtpEndpoint { get; init; }

    /// <summary>The transaction correlation id.</summary>
    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }

    /// <summary>
    /// The operator-specific <c>send</c> template as raw JSON — an arbitrary structure that contains the
    /// placeholder value <see cref="MtsIdConstants.SmsOtpCodePlaceholder"/> somewhere. To submit the code,
    /// pass this whole notification to
    /// <see cref="MtsIdClient.VerifySmsCodeAsync(MtsSmsOtpNotification, string, System.Threading.CancellationToken)"/>,
    /// which clones this template, replaces the placeholder with the user's code, and POSTs it.
    /// </summary>
    [JsonPropertyName("send")]
    public JsonNode? Send { get; init; }
}
