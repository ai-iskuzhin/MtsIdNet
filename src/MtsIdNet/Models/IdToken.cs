using System.Text.Json;

namespace MtsIdNet;

/// <summary>The validated claims of a Mobile ID <c>id_token</c> (spec: "Подробнее про ID Token").</summary>
public sealed record IdToken
{
    /// <summary>The stable, unique subscriber id (<c>sub</c>) — link this to the user's account, never the phone number.</summary>
    public required string Subject { get; init; }

    /// <summary>Token issuer (<c>iss</c>).</summary>
    public required string Issuer { get; init; }

    /// <summary>Intended audiences (<c>aud</c>) — contains the SP's client id.</summary>
    public required IReadOnlyList<string> Audiences { get; init; }

    /// <summary>Authorized party (<c>azp</c>), present when <see cref="Audiences"/> has more than one value.</summary>
    public string? AuthorizedParty { get; init; }

    /// <summary>The nonce echoed from the request object (<c>nonce</c>).</summary>
    public string? Nonce { get; init; }

    /// <summary>Authentication context class / trust level (<c>acr</c>), when the SDK maps its value.</summary>
    public MtsAcr? Acr { get; init; }

    /// <summary>The raw <c>acr</c> claim as sent, whether or not the SDK maps it.</summary>
    public string? AcrRaw { get; init; }

    /// <summary>
    /// The authentication methods used (<c>amr</c>). An entry the SDK does not map yet reads as
    /// <see cref="MtsAmr.Unknown"/>; see <see cref="AuthenticationMethodsRaw"/> for its wire value.
    /// </summary>
    public IReadOnlyList<MtsAmr> AuthenticationMethods { get; init; } = [];

    /// <summary>The raw <c>amr</c> claim as sent, positionally aligned with <see cref="AuthenticationMethods"/>.</summary>
    public IReadOnlyList<string> AuthenticationMethodsRaw { get; init; } = [];

    /// <summary>Expiry (<c>exp</c>).</summary>
    public DateTimeOffset ExpiresAt { get; init; }

    /// <summary>Issued-at (<c>iat</c>).</summary>
    public DateTimeOffset IssuedAt { get; init; }

    /// <summary>When the user was authenticated (<c>auth_time</c>), if present.</summary>
    public DateTimeOffset? AuthTime { get; init; }

    /// <summary>The access-token hash (<c>at_hash</c>), if present.</summary>
    public string? AccessTokenHash { get; init; }

    /// <summary>Hash of the login hint from the original request (<c>hashed_login_hint</c>).</summary>
    public string? HashedLoginHint { get; init; }

    /// <summary>Text shown to the user during authentication (<c>displayed_data</c>), if present.</summary>
    public string? DisplayedData { get; init; }

    /// <summary>The full decoded payload, for any claim not surfaced as a property.</summary>
    public required JsonElement Payload { get; init; }
}

/// <summary>Inputs for validating an <c>id_token</c> against the original authorization request.</summary>
public sealed record IdTokenValidationParameters
{
    /// <summary>Expected issuer — the Mobile ID base URL (e.g. <c>https://idgw.mobileid.mts.ru</c>).</summary>
    public required string ExpectedIssuer { get; init; }

    /// <summary>The SP <c>client_id</c> that must appear in <c>aud</c> (and equal <c>azp</c> when present).</summary>
    public required string ExpectedClientId { get; init; }

    /// <summary>The nonce from the request object that must match the token's <c>nonce</c>.</summary>
    public required string ExpectedNonce { get; init; }

    /// <summary>The <c>acr_values</c> requested; the token's <c>acr</c> must be one of them. Optional.</summary>
    public IReadOnlyList<MtsAcr>? ExpectedAcrValues { get; init; }

    /// <summary>Clock-skew tolerance for the <c>exp</c> check. Defaults to 60s.</summary>
    public TimeSpan ClockSkew { get; init; } = TimeSpan.FromSeconds(60);
}
