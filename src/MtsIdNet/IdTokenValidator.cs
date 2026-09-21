using System.Text.Json;
using MtsIdNet.Crypto;

namespace MtsIdNet;

/// <summary>
/// Validates a Mobile ID <c>id_token</c>: RS256 signature against the MTS JWKS, then the OIDC claim
/// checks the spec requires (issuer, audience/azp, expiry, nonce, acr). Throws
/// <see cref="MtsIdTokenValidationException"/> on any failure.
/// </summary>
/// <remarks>
/// The enum-valued claims are read leniently: an <c>amr</c> the SDK does not map yet becomes
/// <see cref="MtsAmr.Unknown"/> rather than an exception, because <c>amr</c> only reports which
/// confirmation method completed and a token that passes every security check must not be thrown away
/// over it. <c>acr</c> is the trust level, so an unmapped value there still fails the
/// <c>acr_values</c> check. Both raw claims are returned on <see cref="IdToken"/>.
/// </remarks>
public static class IdTokenValidator
{
    /// <summary>Validates <paramref name="idToken"/> with the MTS public <paramref name="keys"/> and returns its claims.</summary>
    /// <param name="idToken">The compact id_token JWT.</param>
    /// <param name="keys">The MTS JWKS (fetch via <c>MtsIdClient.GetJwksAsync</c>).</param>
    /// <param name="parameters">The expectations from the original request.</param>
    /// <param name="now">Current time (for testing); defaults to <see cref="DateTimeOffset.UtcNow"/>.</param>
    public static IdToken Validate(
        string idToken,
        MtsJsonWebKeySet keys,
        IdTokenValidationParameters parameters,
        DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(idToken))
        {
            throw new MtsIdTokenValidationException("id_token is empty.");
        }

        if (keys is null || keys.Keys.Count == 0)
        {
            throw new MtsIdTokenValidationException("No MTS public keys were provided to verify the signature.");
        }

        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        var token = Jose.Decode(idToken);

        var alg = GetString(token.Header, "alg");
        if (!string.Equals(alg, "RS256", StringComparison.Ordinal))
        {
            throw new MtsIdTokenValidationException($"Unsupported id_token signing algorithm '{alg}' (expected RS256).");
        }

        // Select the key by kid; fall back to the sole key if the header omits it.
        var kid = GetString(token.Header, "kid");
        var jwk = keys.FindByKid(kid) ?? (keys.Keys.Count == 1 ? keys.Keys[0] : null)
            ?? throw new MtsIdTokenValidationException($"No JWKS key matches the token kid '{kid}'.");

        using (var rsa = jwk.ToRsa())
        {
            if (!Jose.VerifyRs256(token, rsa))
            {
                throw new MtsIdTokenValidationException("id_token signature verification failed.");
            }
        }

        var payload = token.Payload;

        var issuer = GetString(payload, "iss");
        if (!string.Equals(issuer, parameters.ExpectedIssuer, StringComparison.Ordinal))
        {
            throw new MtsIdTokenValidationException($"Unexpected issuer '{issuer}'.");
        }

        var audiences = ReadStringOrArray(payload, "aud");
        if (!audiences.Contains(parameters.ExpectedClientId))
        {
            throw new MtsIdTokenValidationException("id_token aud does not contain the client id.");
        }

        var azp = GetString(payload, "azp");
        if (audiences.Count > 1 && !string.IsNullOrEmpty(azp) && !string.Equals(azp, parameters.ExpectedClientId, StringComparison.Ordinal))
        {
            throw new MtsIdTokenValidationException("id_token azp does not equal the client id.");
        }

        var exp = ReadUnixTime(payload, "exp") ?? throw new MtsIdTokenValidationException("id_token is missing exp.");
        var current = now ?? DateTimeOffset.UtcNow;
        if (current > exp + parameters.ClockSkew)
        {
            throw new MtsIdTokenValidationException("id_token has expired.");
        }

        var nonce = GetString(payload, "nonce");
        if (!string.Equals(nonce, parameters.ExpectedNonce, StringComparison.Ordinal))
        {
            throw new MtsIdTokenValidationException("id_token nonce does not match the request.");
        }

        // acr/amr are read leniently here: the token is already authenticated by its signature, iss, aud,
        // nonce and exp, so a Mobile ID value the SDK doesn't map yet must not discard a completed, paid
        // verification. Both raw claims are surfaced on the result so callers can log the new value and
        // report it. (MtsEnum.ParseAcr/ParseAmr still throw for callers that want the strict reading.)
        var acrRaw = GetString(payload, "acr");
        var acrKnown = MtsEnum.TryParseAcr(acrRaw, out var parsedAcr);
        var acr = acrRaw is null || !acrKnown ? (MtsAcr?)null : parsedAcr;
        if (parameters.ExpectedAcrValues is { Count: > 0 } expected && acrRaw is not null && (!acrKnown || !expected.Contains(parsedAcr)))
        {
            // An acr the SDK cannot map is, by definition, not one of the requested levels — and acr is
            // the trust level, so it is checked, not waved through.
            throw new MtsIdTokenValidationException($"id_token acr '{acrRaw}' was not among the requested acr_values.");
        }

        var amrRaw = ReadStringOrArray(payload, "amr");
        var amr = amrRaw.Select(v => MtsEnum.TryParseAmr(v, out var m) ? m : MtsAmr.Unknown).ToList();

        return new IdToken
        {
            Subject = GetString(payload, "sub") ?? throw new MtsIdTokenValidationException("id_token is missing sub."),
            Issuer = issuer!,
            Audiences = audiences,
            AuthorizedParty = azp,
            Nonce = nonce,
            Acr = acr,
            AcrRaw = acrRaw,
            AuthenticationMethods = amr,
            AuthenticationMethodsRaw = amrRaw,
            ExpiresAt = exp,
            IssuedAt = ReadUnixTime(payload, "iat") ?? default,
            AuthTime = ReadUnixTime(payload, "auth_time"),
            AccessTokenHash = GetString(payload, "at_hash"),
            HashedLoginHint = GetString(payload, "hashed_login_hint"),
            DisplayedData = GetString(payload, "displayed_data"),
            Payload = payload.Clone()
        };
    }

    private static string? GetString(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString()
            : null;

    private static IReadOnlyList<string> ReadStringOrArray(JsonElement obj, string name)
    {
        if (obj.ValueKind != JsonValueKind.Object || !obj.TryGetProperty(name, out var v))
        {
            return [];
        }

        return v.ValueKind switch
        {
            JsonValueKind.String => [v.GetString()!],
            JsonValueKind.Array => [.. v.EnumerateArray().Where(e => e.ValueKind == JsonValueKind.String).Select(e => e.GetString()!)],
            _ => []
        };
    }

    private static DateTimeOffset? ReadUnixTime(JsonElement obj, string name) =>
        obj.ValueKind == JsonValueKind.Object && obj.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var s)
            ? DateTimeOffset.FromUnixTimeSeconds(s)
            : null;
}
