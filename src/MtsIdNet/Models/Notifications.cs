using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// The final result notification Mobile ID POSTs to the SP's <c>notification_uri</c> when authentication
/// completes. Carries the <c>id_token</c> (validate it before trusting <see cref="IdToken.Subject"/>).
/// The request is authorized with <c>Authorization: bearer {client_notification_token}</c> — verify it.
/// </summary>
public sealed record MtsNotification
{
    /// <summary>The authentication request id (matches the <c>/si-authorize</c> response).</summary>
    [JsonPropertyName("auth_req_id")]
    public string? AuthReqId { get; init; }

    /// <summary>An opaque access token (usable, for example, with <c>/oidc/premiuminfo</c>).</summary>
    [JsonPropertyName("access_token")]
    public string? AccessToken { get; init; }

    /// <summary>Token type, typically <c>Bearer</c>.</summary>
    [JsonPropertyName("token_type")]
    public string? TokenType { get; init; }

    /// <summary>The OIDC id_token as a signed JWT. Validate with <see cref="IdTokenValidator"/>.</summary>
    [JsonPropertyName("id_token")]
    public string? IdToken { get; init; }

    /// <summary>Lifetime of the access token in seconds.</summary>
    [JsonPropertyName("expires_in")]
    public int? ExpiresIn { get; init; }

    /// <summary>The transaction correlation id.</summary>
    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }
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

    /// <summary>The dynamic HTTPS URL to POST the user-entered code to (see <see cref="MtsIdClient.VerifySmsCodeAsync"/>).</summary>
    [JsonPropertyName("smsotp_endpoint")]
    public string? SmsOtpEndpoint { get; init; }

    /// <summary>The transaction correlation id.</summary>
    [JsonPropertyName("correlation_id")]
    public string? CorrelationId { get; init; }

    /// <summary>Describes what the SP should collect from the user (e.g. <c>verify_code</c>).</summary>
    [JsonPropertyName("send")]
    public MtsSmsOtpSend? Send { get; init; }
}

/// <summary>The <c>send</c> block of an <see cref="MtsSmsOtpNotification"/>.</summary>
public sealed record MtsSmsOtpSend
{
    /// <summary>The field Mobile ID expects back — typically the literal placeholder <c>enter_otp_code</c>.</summary>
    [JsonPropertyName("verify_code")]
    public string? VerifyCode { get; init; }
}
