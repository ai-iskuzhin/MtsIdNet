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

    /// <summary>SMS one-time code (<c>SMS_OTP</c>).</summary>
    SmsOtp
}

/// <summary>The authentication trust level, from the <c>acr</c>/<c>acr_values</c> field.</summary>
public enum MtsAcr
{
    /// <summary><c>2</c> — Seamless, PUSH-OK, USSD-OK, SMS-OTP, SMS-URL.</summary>
    Standard,

    /// <summary><c>3</c> — PUSH-PIN.</summary>
    PushPin
}

/// <summary>Wire (string) conversions for the protocol enums. Unknown values throw <see cref="MtsIdUnsupportedValueException"/>.</summary>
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
    public static MtsAmr ParseAmr(string? value) => value switch
    {
        "SEAM_OK" => MtsAmr.Seamless,
        "SIM_OK" => MtsAmr.SimPush,
        "USSD_OK" => MtsAmr.Ussd,
        "SMS_OTP" => MtsAmr.SmsOtp,
        _ => throw new MtsIdUnsupportedValueException("amr", value)
    };

    /// <summary>The wire string for an <see cref="MtsAcr"/>.</summary>
    public static string ToWire(this MtsAcr acr) => acr switch
    {
        MtsAcr.Standard => "2",
        MtsAcr.PushPin => "3",
        _ => throw new MtsIdUnsupportedValueException("acr", acr.ToString())
    };

    /// <summary>Parses an <c>acr</c> wire value; throws (with the issue link) on an unmapped value.</summary>
    public static MtsAcr ParseAcr(string? value) => value switch
    {
        "2" => MtsAcr.Standard,
        "3" => MtsAcr.PushPin,
        _ => throw new MtsIdUnsupportedValueException("acr", value)
    };

    /// <summary>The space-separated wire form of an <c>acr_values</c> priority list.</summary>
    public static string ToWire(IEnumerable<MtsAcr> acrValues) => string.Join(" ", acrValues.Select(ToWire));

    /// <summary>Parses a space-separated <c>acr_values</c> list; throws on any unmapped value.</summary>
    public static IReadOnlyList<MtsAcr> ParseAcrValues(string? value) =>
        string.IsNullOrWhiteSpace(value)
            ? []
            : [.. value!.Split([' '], StringSplitOptions.RemoveEmptyEntries).Select(ParseAcr)];
}
