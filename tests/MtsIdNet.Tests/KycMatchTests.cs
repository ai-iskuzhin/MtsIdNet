using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MtsIdNet;
using MtsIdNet.Crypto;

namespace MtsIdNet.Tests;

public sealed class KycMatchTests
{
    [Fact]
    public void Jwe_round_trips_request_body()
    {
        using var recipient = RSA.Create(2048);
        const string plaintext = """{"given_name":"ИВАН","family_name":"ИВАНОВ"}""";

        var jwe = Jwe.Encrypt(plaintext, recipient);

        Assert.Equal(5, jwe.Split('.').Length); // compact JWE: header.key.iv.ct.tag
        Assert.Equal(plaintext, Jwe.Decrypt(jwe, recipient));
    }

    [Theory]
    [InlineData("Y", MtsMatchStatus.Match)]
    [InlineData("N-NA", MtsMatchStatus.NotMatchNotAvailable)]
    [InlineData("N-AV", MtsMatchStatus.NotMatchAvailable)]
    [InlineData("N-AD", MtsMatchStatus.NotMatchAccessDenied)]
    public void ParseStatus_maps_wire_values(string wire, MtsMatchStatus expected) =>
        Assert.Equal(expected, KycMatchResult.ParseStatus(wire));

    [Fact]
    public void ParseStatus_throws_with_issue_link_on_unmapped_value()
    {
        var ex = Assert.Throws<MtsIdUnsupportedValueException>(() => KycMatchResult.ParseStatus("MAYBE"));
        Assert.Equal("MAYBE", ex.Value);
        Assert.Contains("github.com/ai-iskuzhin/MtsIdNet/issues/new", ex.Message);
    }

    [Fact]
    public void FromJson_extracts_sub_and_match_fields()
    {
        var json = JsonDocument.Parse("""
            {"sub":"22735ae2","given_name_match":"Y","family_name_match":"Y","birthdate_match":"N-AV"}
            """).RootElement;

        var result = KycMatchResult.FromJson(json);

        Assert.Equal("22735ae2", result.Subject);
        Assert.Equal(MtsMatchStatus.Match, result.GivenName);
        Assert.Equal(MtsMatchStatus.NotMatchAvailable, result.Birthdate);
        Assert.Null(result.Email); // not returned
    }

    [Fact]
    public async Task KycMatchAsync_encrypts_request_and_decrypts_response_end_to_end()
    {
        using var spEncKey = RSA.Create(2048);       // SP enc key (decrypts the response)
        using var operatorEncKey = RSA.Create(2048); // operator enc key (decrypts our request)
        using var signing = RSA.Create(2048);

        // The gateway: decrypt our request with the operator key, return an encrypted result to the SP key.
        using var handler = new KycHandler(operatorEncKey, spEncKey);
        var client = new MtsIdClient(new HttpClient(handler), new MtsIdClientOptions
        {
            ClientId = "mts_test_service",
            SigningKey = signing,
            SigningKeyId = "sig-kid",
            NotificationUri = "https://service-provider.io/notification_uri/",
            EncryptionKey = spEncKey,
            EncryptionKeyId = "enc-kid"
        });

        var operatorJwks = new MtsJsonWebKeySet { Keys = [MtsJsonWebKey.FromRsaPublicKey(operatorEncKey, "op-enc", "enc")] };

        var result = await client.KycMatchAsync("access-token", new KycMatchRequest
        {
            GivenName = "ИВАН", FamilyName = "ИВАНОВ", Birthdate = "1995-11-28"
        }, operatorJwks);

        Assert.Equal("22735ae2", result.Subject);
        Assert.Equal(MtsMatchStatus.Match, result.GivenName);
        Assert.Equal(MtsMatchStatus.Match, result.FamilyName);
        Assert.Equal(MtsMatchStatus.NotMatchAvailable, result.Birthdate);
    }

    [Fact]
    public void Published_jwks_includes_sig_and_enc_when_encryption_configured()
    {
        using var signing = RSA.Create(2048);
        using var enc = RSA.Create(2048);
        var client = new MtsIdClient(new HttpClient(new KycHandler(enc, enc)), new MtsIdClientOptions
        {
            ClientId = "c", SigningKey = signing, SigningKeyId = "sig-kid",
            NotificationUri = "https://sp/notification", EncryptionKey = enc, EncryptionKeyId = "enc-kid"
        });

        var jwks = client.BuildPublishedJwks();

        Assert.Equal(2, jwks.Keys.Count);
        Assert.Contains(jwks.Keys, k => k.Use == "sig" && k.Alg == "RS256" && k.Kid == "sig-kid");
        Assert.Contains(jwks.Keys, k => k.Use == "enc" && k.Alg == "RSA-OAEP" && k.Kid == "enc-kid");
    }

    /// <summary>Stands in for the gateway: decrypts the request JWE, returns an encrypted match result.</summary>
    private sealed class KycHandler(RSA operatorPrivate, RSA spPublic) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var requestJwe = await request.Content!.ReadAsStringAsync(cancellationToken);
            var requestJson = Jwe.Decrypt(requestJwe, operatorPrivate);
            using var doc = JsonDocument.Parse(requestJson);
            Assert.Equal("ИВАН", doc.RootElement.GetProperty("given_name").GetString());

            var resultJwe = Jwe.Encrypt(
                """{"sub":"22735ae2","given_name_match":"Y","family_name_match":"Y","birthdate_match":"N-AV"}""",
                spPublic);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(resultJwe, Encoding.ASCII, "application/jwt")
            };
        }
    }
}
