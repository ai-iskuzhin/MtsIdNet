using System.Net;
using System.Security.Cryptography;
using MtsIdNet;

namespace MtsIdNet.Tests;

public sealed class IdentityEndpointTests
{
    private static MtsIdClient NewClient(HttpMessageHandler handler) =>
        new(new HttpClient(handler), new MtsIdClientOptions
        {
            ClientId = "c",
            SigningKey = RSA.Create(2048),
            SigningKeyId = "sig",
            NotificationUri = "https://sp/notification"
        });

    [Fact]
    public async Task GetPremiumInfo_sends_bearer_and_parses_identity_claims()
    {
        using var handler = new RecordingHandler("""
            {
              "sub":"22735ae2","given_name":"Иван","middle_name":"Иванович","family_name":"Иванов",
              "birthdate":"1995-11-28","email":"i@example.com",
              "address":{"locality":"Москва","postal_code":"101000"},
              "passport_series":"4509"
            }
            """);

        var info = await NewClient(handler).GetPremiumInfoAsync("access-token");

        Assert.Equal("Иван", info.GivenName);
        Assert.Equal("Иванов", info.FamilyName);
        Assert.Equal("Москва", info.Address!.Locality);
        Assert.Equal("Bearer access-token", handler.Authorization);
        Assert.EndsWith("/oidc/premiuminfo", handler.RequestUri!.AbsolutePath);
        // Unmapped claims (passport) survive in Raw.
        Assert.True(info.Raw!.ContainsKey("passport_series"));
    }

    [Fact]
    public async Task GetOpenIdConfiguration_parses_jwks_uri()
    {
        using var handler = new RecordingHandler("""
            {"issuer":"https://idgw.mobileid.mts.ru","jwks_uri":"https://idgw.mobileid.mts.ru/oidc/jwks"}
            """);

        var config = await NewClient(handler).GetOpenIdConfigurationAsync();

        Assert.Equal("https://idgw.mobileid.mts.ru", config.Issuer);
        Assert.Equal("https://idgw.mobileid.mts.ru/oidc/jwks", config.JwksUri);
        Assert.EndsWith("/.well-known/openid-configuration", handler.RequestUri!.AbsolutePath);
    }

    private sealed class RecordingHandler(string responseBody, HttpStatusCode statusCode = HttpStatusCode.OK) : HttpMessageHandler
    {
        public Uri? RequestUri { get; private set; }
        public string? Authorization { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            RequestUri = request.RequestUri;
            Authorization = request.Headers.Authorization?.ToString();
            return Task.FromResult(new HttpResponseMessage(statusCode) { Content = new StringContent(responseBody) });
        }
    }
}
