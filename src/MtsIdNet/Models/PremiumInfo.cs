using System.Text.Json;
using System.Text.Json.Serialization;

namespace MtsIdNet;

/// <summary>
/// Identity data returned by <c>POST /oidc/premiuminfo</c> (the "Автозаполнение формы / Идентификация"
/// service). The exact field set depends on the granted scope/tariff (<c>mc_identity_basic</c>,
/// <c>mc_identity_basic_address</c>, <c>mc_identity_full</c>); fields not surfaced here are available via
/// <see cref="Raw"/>. Field names follow the OIDC standard claims. See
/// https://developers.mts.ru/mobile-id/documentation/n_premiuminfo.
/// </summary>
public sealed record PremiumInfo
{
    /// <summary>Stable subscriber id (matches the id_token <c>sub</c>).</summary>
    [JsonPropertyName("sub")]
    public string? Subject { get; init; }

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

    /// <summary>Gender.</summary>
    [JsonPropertyName("gender")]
    public string? Gender { get; init; }

    /// <summary>E-mail address.</summary>
    [JsonPropertyName("email")]
    public string? Email { get; init; }

    /// <summary>Phone number, when the phone-number scope is granted.</summary>
    [JsonPropertyName("phone_number")]
    public string? PhoneNumber { get; init; }

    /// <summary>Postal address (standard OIDC <c>address</c> claim), when an address scope is granted.</summary>
    [JsonPropertyName("address")]
    public PremiumAddress? Address { get; init; }

    /// <summary>Any claim not surfaced as a property (e.g. passport fields for the full tier).</summary>
    [JsonExtensionData]
    public IDictionary<string, JsonElement>? Raw { get; init; }
}

/// <summary>The OIDC <c>address</c> claim returned by premiuminfo.</summary>
public sealed record PremiumAddress
{
    /// <summary>Full formatted address.</summary>
    [JsonPropertyName("formatted")]
    public string? Formatted { get; init; }

    /// <summary>Street address (street, house, building, flat).</summary>
    [JsonPropertyName("street_address")]
    public string? StreetAddress { get; init; }

    /// <summary>City / locality.</summary>
    [JsonPropertyName("locality")]
    public string? Locality { get; init; }

    /// <summary>Region.</summary>
    [JsonPropertyName("region")]
    public string? Region { get; init; }

    /// <summary>Postal index.</summary>
    [JsonPropertyName("postal_code")]
    public string? PostalCode { get; init; }

    /// <summary>Country.</summary>
    [JsonPropertyName("country")]
    public string? Country { get; init; }

    /// <summary>Any address component not surfaced above.</summary>
    [JsonExtensionData]
    public IDictionary<string, JsonElement>? Raw { get; init; }
}
