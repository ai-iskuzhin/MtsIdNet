using MtsIdNet;

namespace MtsIdNet.Tests.Integration;

/// <summary>
/// Smoke test against the live MTS Mobile ID JWKS endpoint. Network-gated: only runs when
/// MTSID_RUN_INTEGRATION=1 so CI/offline runs stay green.
/// </summary>
public sealed class JwksEndpointTests
{
    private static bool Enabled => Environment.GetEnvironmentVariable("MTSID_RUN_INTEGRATION") == "1";

    [Fact]
    public async Task GetJwks_returns_signing_keys()
    {
        if (!Enabled)
        {
            return; // Set MTSID_RUN_INTEGRATION=1 to run live integration tests.
        }

        using var http = new HttpClient();
        var keys = await new MtsIdClient(http, new MtsIdClientOptions
        {
            ClientId = "placeholder",
            SigningKey = System.Security.Cryptography.RSA.Create(2048),
            SigningKeyId = "placeholder",
            NotificationUri = "https://example.org/notification"
        }).GetJwksAsync();

        Assert.NotEmpty(keys.Keys);
    }
}
