namespace MtsIdNet;

/// <summary>The authentication method that completed the flow, from the <c>amr</c> claim of the id_token.</summary>
public enum MtsAmr
{
    /// <summary>Seamless verification via HTTP Header Enrichment (<c>SEAM_OK</c>).</summary>
    Seamless,

    /// <summary>SIM push confirmation (<c>SIM_OK</c>).</summary>
    SimPush,

    /// <summary>USSD confirmation (<c>USSD_OK</c>).</summary>
    Ussd,

    /// <summary>SMS one-time code (<c>SMS_OTP</c>, also sent as <c>OTP_OK</c> by some operators).</summary>
    SmsOtp,

    /// <summary>
    /// An <c>amr</c> value this SDK does not map yet. Only produced by the lenient readers
    /// (<see cref="MtsEnum.TryParseAmr"/>, <see cref="IdTokenValidator"/>); never by
    /// <see cref="MtsEnum.ParseAmr"/>, which still throws.
    /// </summary>
    /// <remarks>
    /// <c>amr</c> is informational — it reports which confirmation method completed, and the token is
    /// already authenticated by its signature, <c>iss</c>, <c>aud</c>, <c>nonce</c> and <c>exp</c>. An
    /// operator string the SDK has not seen yet must therefore not cost a completed verification, so
    /// <see cref="IdTokenValidator"/> maps it here and keeps the wire value in
    /// <see cref="IdToken.AuthenticationMethodsRaw"/>. Please still report it at
    /// <see cref="MtsIdConstants.IssueUrl"/> so it gets a proper mapping.
    /// </remarks>
    Unknown
}

/// <summary>The authentication trust level, from the <c>acr</c>/<c>acr_values</c> field.</summary>
public enum MtsAcr
{
    /// <summary><c>2</c> — Seamless, PUSH-OK, USSD-OK, SMS-OTP, SMS-URL.</summary>
    Standard,

    /// <summary><c>3</c> — PUSH-PIN.</summary>
    PushPin
}

/// <summary>
/// Wire (string) conversions for the protocol enums. The <c>Parse*</c> readers throw
/// <see cref="MtsIdUnsupportedValueException"/> on an unmapped value; the <c>TryParse*</c> ones report it
/// instead, for paths where a value the SDK has not seen yet must not abort a flow in progress.
/// </summary>
public static class MtsEnum
{
    /// <summary>The wire string for an <see cref="MtsAmr"/>.</summary>
    public static string ToWire(this MtsAmr amr) => amr switch
    {
        MtsAmr.Seamless => "SEAM_OK",
        MtsAmr.SimPush => "SIM_OK",
        MtsAmr.Ussd => "USSD_OK",
        MtsAmr.SmsOtp => "SMS_OTP",
        _ => throw new MtsIdUnsupportedValueException("amr", amr.ToString())
    };

    /// <summary>Parses an <c>amr</c> wire value; throws (with the issue link) on an unmapped value.</summary>
    /// <remarks>
    /// Use <see cref="TryParseAmr"/> on a path where an unmapped value must not abort the flow —
    /// <see cref="IdTokenValidator"/> does, so a new operator string cannot discard a valid id_token.
    /// </remarks>
    public static MtsAmr ParseAmr(string? value) =>
        TryParseAmr(value, out var amr) ? amr : throw new MtsIdUnsupportedValueException("amr", value);

    /// <summary>Parses an <c>amr</c> wire value, returning <see langword="false"/> instead of throwing on an unmapped one.</summary>
    /// <param name="value">The wire value.</param>
    /// <param name="amr">The mapped method, or <see cref="MtsAmr.Unknown"/> when unmapped.</param>
    public static bool TryParseAmr(string? value, out MtsAmr amr)
    {
        switch (value)
        {
            case "SEAM_OK": amr = MtsAmr.Seamless; return true;
            case "SIM_OK": amr = MtsAmr.SimPush; return true;
            case "USSD_OK": amr = MtsAmr.Ussd; return true;
            // The aggregation gateway reports a completed SMS-OTP leg as "SMS_OTP" for MTS subscribers
            // and as "OTP_OK" for the other operators behind it (observed on Tele2) — same method.
            case "SMS_OTP":
            case "OTP_OK": amr = MtsAmr.SmsOtp; return true;
            default: amr = MtsAmr.Unknown; return false;
        }
    }

    /// <summary>The wire string for an <see cref="MtsAcr"/>.</summary>
    public static string ToWire(this MtsAcr acr) => acr switch
    {
        MtsAcr.Standard => "2",
        MtsAcr.PushPin => "3",
        _ => throw new MtsIdUnsupportedValueException("acr", acr.ToString())
    };

    /// <summary>Parses an <c>acr</c> wire value; throws (with the issue link) on an unmapped value.</summary>
    public static MtsAcr ParseAcr(string? value) =>
        TryParseAcr(value, out var acr) ? acr : throw new MtsIdUnsupportedValueException("acr", value);

    /// <summary>Parses an <c>acr</c> wire value, returning <see langword="false"/> instead of throwing on an unmapped one.</summary>
    /// <param name="value">The wire value.</param>
    /// <param name="acr">The mapped trust level; undefined when the value is unmapped.</param>
    public static bool TryParseAcr(string? value, out MtsAcr acr)
    {
        switch (value)
        {
            case "2": acr = MtsAcr.Standard; return true;
            case "3": acr = MtsAcr.PushPin; return true;
            default: acr = default; return false;
        }
    }

    /// <summary>The space-separated wire form of an <c>acr_values</c> priority list.</summary>
    public static string ToWire(IEnumerable<MtsAcr> acrValues) => string.Join(" ", acrValues.Select(ToWire));

    /// <summary>Parses a space-separated <c>acr_values</c> list; throws on any unmapped value.</summary>
    public static IReadOnlyList<MtsAcr> ParseAcrValues(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : [.. value!.Split([' '], StringSplitOptions.RemoveEmptyEntries).Select(ParseAcr)];
}
