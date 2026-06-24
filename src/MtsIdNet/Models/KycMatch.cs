using System.Text.Json;
using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// The user data to verify against the operator's records via <c>kyc-match-split</c> (scope
/// <c>mc_kyc_plain</c>). Serialized to JSON and JWE-encrypted before sending. Add fields the operator
/// supports (e.g. address/passport) through <see cref="Extra"/>.
/// </summary>
public sealed record KycMatchRequest
{
    /// <summary>Given (first) name.</summary>
    [JsonPropertyName("given_name")]
    public string? GivenName { get; init; }

    /// <summary>Middle name / patronymic.</summary>
    [JsonPropertyName("middle_name")]
    public string? MiddleName { get; init; }

    /// <summary>Family (last) name.</summary>
    [JsonPropertyName("family_name")]
    public string? FamilyName { get; init; }

    /// <summary>Birth date (<c>YYYY-MM-DD</c>).</summary>
    [JsonPropertyName("birthdate")]
    public string? Birthdate { get; init; }

    /// <summary>E-mail address.</summary>
    [JsonPropertyName("email")]
    public string? Email { get; init; }

    /// <summary>Any additional fields the operator supports (passport, address, …).</summary>
    [JsonExtensionData]
    public IDictionary<string, JsonElement>? Extra { get; init; }
}

/// <summary>The verification outcome for one field (spec: статусы Y / N-NA / N-AV / N-AD).</summary>
public enum MtsMatchStatus
{
    /// <summary><c>Y</c> — verification succeeded (data matches).</summary>
    Match,

    /// <summary><c>N-NA</c> — failed: the operator has no such data.</summary>
    NotMatchNotAvailable,

    /// <summary><c>N-AV</c> — failed: the data is available but did not match.</summary>
    NotMatchAvailable,

    /// <summary><c>N-AD</c> — failed: data available but access denied (user/operator policy).</summary>
    NotMatchAccessDenied
}

/// <summary>The decrypted <c>kyc-match-split</c> result: the subject and a per-field match status.</summary>
public sealed record KycMatchResult
{
    /// <summary>The subscriber id the verification was run for (<c>sub</c>).</summary>
    public required string Subject { get; init; }

    /// <summary>Per-field match status, keyed by the field name without the <c>_match</c> suffix (e.g. <c>given_name</c>).</summary>
    public required IReadOnlyDictionary<string, MtsMatchStatus> Matches { get; init; }

    /// <summary>The full decrypted payload.</summary>
    public required JsonElement Payload { get; init; }

    /// <summary>Match status for <c>given_name</c>, if returned.</summary>
    public MtsMatchStatus? GivenName => Get("given_name");

    /// <summary>Match status for <c>middle_name</c>, if returned.</summary>
    public MtsMatchStatus? MiddleName => Get("middle_name");

    /// <summary>Match status for <c>family_name</c>, if returned.</summary>
    public MtsMatchStatus? FamilyName => Get("family_name");

    /// <summary>Match status for <c>birthdate</c>, if returned.</summary>
    public MtsMatchStatus? Birthdate => Get("birthdate");

    /// <summary>Match status for <c>email</c>, if returned.</summary>
    public MtsMatchStatus? Email => Get("email");

    private MtsMatchStatus? Get(string field) => Matches.TryGetValue(field, out var v) ? v : null;

    /// <summary>Parses the wire status (<c>Y</c>, <c>N-NA</c>, <c>N-AV</c>, <c>N-AD</c>); throws (with the issue link) on an unmapped value.</summary>
    public static MtsMatchStatus ParseStatus(string? value) => value switch
    {
        "Y" => MtsMatchStatus.Match,
        "N-NA" => MtsMatchStatus.NotMatchNotAvailable,
        "N-AV" => MtsMatchStatus.NotMatchAvailable,
        "N-AD" => MtsMatchStatus.NotMatchAccessDenied,
        _ => throw new MtsIdUnsupportedValueException("kyc match status", value)
    };

    /// <summary>Builds a result from the decrypted JSON: <c>sub</c> plus every <c>*_match</c> field.</summary>
    public static KycMatchResult FromJson(JsonElement payload)
    {
        var matches = new Dictionary<string, MtsMatchStatus>(StringComparer.Ordinal);
        string? sub = null;

        if (payload.ValueKind == JsonValueKind.Object)
        {
            foreach (var prop in payload.EnumerateObject())
            {
                if (prop.NameEquals("sub") && prop.Value.ValueKind == JsonValueKind.String)
                {
                    sub = prop.Value.GetString();
                }
                else if (prop.Name.EndsWith("_match", StringComparison.Ordinal) && prop.Value.ValueKind == JsonValueKind.String)
                {
                    matches[prop.Name[..^"_match".Length]] = ParseStatus(prop.Value.GetString());
                }
            }
        }

        return new KycMatchResult
        {
            Subject = sub ?? throw new MtsIdProtocolException("KYC response is missing 'sub'."),
            Matches = matches,
            Payload = payload
        };
    }
}
