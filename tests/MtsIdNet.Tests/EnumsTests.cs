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
