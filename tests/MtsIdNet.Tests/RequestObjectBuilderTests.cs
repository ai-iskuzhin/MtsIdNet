using System.Security.Cryptography;
using System.Text.Json;
using MtsIdNet;
using MtsIdNet.Crypto;

namespace MtsIdNet.Tests;

public sealed class RequestObjectBuilderTests
{
    private static MtsIdClientOptions Options(RSA rsa) => new()
    {
        ClientId = "mts_test_service",
        SigningKey = rsa,
        SigningKeyId = "rsa_kid",
        NotificationUri = "https://service-provider.io/notification_uri/"
    };

    [Fact]
    public void Build_signs_request_with_required_claims_and_verifies_against_public_key()
    {
        using var rsa = RSA.Create(2048);
        var built = new MtsRequestObjectBuilder(Options(rsa)).Build(new RequestObjectParameters
        {
            Scope = "openid mc_authn",
            LoginHint = RequestObjectParameters.ForMsisdn("+7 915 000 00 00"),
            ClientNotificationToken = "tok-123"
        });

        var decoded = Jose.Decode(built.RequestJwt);

        // Signature verifies with the published public key.
        using (var pub = MtsJsonWebKey.FromRsaPublicKey(rsa, "rsa_kid").ToRsa())
        {
            Assert.True(Jose.VerifyRs256(decoded, pub));
        }

        Assert.Equal("RS256", decoded.Header.GetProperty("alg").GetString());
        Assert.Equal("rsa_kid", decoded.Header.GetProperty("kid").GetString());

        var p = decoded.Payload;
        Assert.Equal("mc_si_async_code", p.GetProperty("response_type").GetString());
        Assert.Equal("mts_test_service", p.GetProperty("client_id").GetString());
        Assert.Equal("mts_test_service", p.GetProperty("iss").GetString());
        Assert.Equal("https://idgw.mobileid.mts.ru", p.GetProperty("aud").GetString());
        Assert.Equal("openid mc_authn", p.GetProperty("scope").GetString());
        Assert.Equal("mc_si_r2_v1.0", p.GetProperty("version").GetString());
        Assert.Equal("MSISDN:79150000000", p.GetProperty("login_hint").GetString());
        Assert.Equal("2", p.GetProperty("acr_values").GetString());
        Assert.Equal("https://service-provider.io/notification_uri/", p.GetProperty("notification_uri").GetString());
        Assert.Equal("tok-123", p.GetProperty("client_notification_token").GetString());
        Assert.Equal(built.Nonce, p.GetProperty("nonce").GetString());
        Assert.Equal(built.CorrelationId, p.GetProperty("correlation_id").GetString());
    }

    [Fact]
    public void Build_generates_nonce_and_correlation_when_absent()
    {
        using var rsa = RSA.Create(2048);
        var built = new MtsRequestObjectBuilder(Options(rsa)).Build(new RequestObjectParameters
        {
            Scope = "openid mc_authn",
            LoginHint = "MSISDN:79150000000",
            ClientNotificationToken = "tok"
        });

        Assert.True(Guid.TryParse(built.Nonce, out _));
        Assert.True(Guid.TryParse(built.CorrelationId, out _));
    }

    [Fact]
    public void Build_rejects_missing_required_inputs()
    {
        using var rsa = RSA.Create(2048);
        var builder = new MtsRequestObjectBuilder(Options(rsa));

        Assert.Throws<ArgumentException>(() => builder.Build(new RequestObjectParameters
        {
            Scope = "", LoginHint = "MSISDN:7", ClientNotificationToken = "t"
        }));
        Assert.Throws<ArgumentException>(() => builder.Build(new RequestObjectParameters
        {
            Scope = "openid", LoginHint = "", ClientNotificationToken = "t"
        }));
    }
}
