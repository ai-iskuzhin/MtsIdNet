using MtsIdNet;

namespace MtsIdNet.Tests;

public sealed class EnumsTests
{
    [Theory]
    [InlineData("SEAM_OK", MtsAmr.Seamless)]
    [InlineData("SIM_OK", MtsAmr.SimPush)]
    [InlineData("USSD_OK", MtsAmr.Ussd)]
    [InlineData("SMS_OTP", MtsAmr.SmsOtp)]
    public void Amr_round_trips(string wire, MtsAmr value)
    {
        Assert.Equal(value, MtsEnum.ParseAmr(wire));
        Assert.Equal(wire, value.ToWire());
    }

    [Fact]
    public void Amr_accepts_OTP_OK_as_an_alias_for_SMS_OTP()
    {
        // Sent by the aggregation gateway for a completed SMS-OTP leg on a non-MTS subscriber (Tele2).
        // It is an inbound alias only: SmsOtp still serializes back as the canonical "SMS_OTP".
        Assert.Equal(MtsAmr.SmsOtp, MtsEnum.ParseAmr("OTP_OK"));
        Assert.True(MtsEnum.TryParseAmr("OTP_OK", out var amr));
        Assert.Equal(MtsAmr.SmsOtp, amr);
        Assert.Equal("SMS_OTP", MtsAmr.SmsOtp.ToWire());
    }

    [Fact]
    public void TryParse_reports_an_unmapped_value_instead_of_throwing()
    {
        Assert.False(MtsEnum.TryParseAmr("FACE_ID", out var amr));
        Assert.Equal(MtsAmr.Unknown, amr);

        Assert.False(MtsEnum.TryParseAcr("9", out _));
    }

    [Fact]
    public void Unknown_amr_has_no_wire_form()
    {
        Assert.Throws<MtsIdUnsupportedValueException>(() => MtsAmr.Unknown.ToWire());
    }

    [Theory]
    [InlineData("2", MtsAcr.Standard)]
    [InlineData("3", MtsAcr.PushPin)]
    public void Acr_round_trips(string wire, MtsAcr value)
    {
        Assert.Equal(value, MtsEnum.ParseAcr(wire));
        Assert.Equal(wire, value.ToWire());
    }

    [Fact]
    public void AcrValues_list_serializes_in_priority_order()
    {
        Assert.Equal("3 2", MtsEnum.ToWire([MtsAcr.PushPin, MtsAcr.Standard]));
        Assert.Equal([MtsAcr.PushPin, MtsAcr.Standard], MtsEnum.ParseAcrValues("3 2"));
    }

    [Fact]
    public void Unmapped_values_throw_with_issue_link()
    {
        var amr = Assert.Throws<MtsIdUnsupportedValueException>(() => MtsEnum.ParseAmr("FACE_ID"));
        Assert.Equal("amr", amr.Field);
        Assert.Contains(MtsIdConstants.IssueUrl, amr.Message);

        Assert.Throws<MtsIdUnsupportedValueException>(() => MtsEnum.ParseAcr("9"));
    }
}
