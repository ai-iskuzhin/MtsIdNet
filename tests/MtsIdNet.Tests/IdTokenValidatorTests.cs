using System.Security.Cryptography;
using MtsIdNet;
using MtsIdNet.Crypto;

namespace MtsIdNet.Tests;

public sealed class IdTokenValidatorTests
{
    private const string Issuer = "https://idgw.mobileid.mts.ru";
    private const string ClientId = "mts_test_service";
    private const string Nonce = "02bc3068-75f3-4b55-a327-56bbc7a0d863";

    private static string SignIdToken(RSA rsa, string kid, IReadOnlyDictionary<string, object?> claims) =>
        Jose.SignRs256(claims, kid, rsa);

    private static Dictionary<string, object?> ValidClaims(DateTimeOffset now) => new()
    {
        ["sub"] = "873d1a98-23ef-42be-a14c-f577674fd349",
        ["iss"] = Issuer,
        ["aud"] = ClientId,
        ["nonce"] = Nonce,
        ["acr"] = "2",
        ["amr"] = new[] { "SIM_OK" },
        ["iat"] = now.ToUnixTimeSeconds(),
        ["exp"] = now.AddMinutes(5).ToUnixTimeSeconds()
    };

    private static IdTokenValidationParameters Parameters() => new()
    {
        ExpectedIssuer = Issuer,
        ExpectedClientId = ClientId,
        ExpectedNonce = Nonce,
        ExpectedAcrValues = [MtsAcr.Standard]
    };

    [Fact]
    public void Validate_accepts_a_well_formed_token_and_maps_claims()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var token = SignIdToken(rsa, "rsa1", ValidClaims(now));

        var result = IdTokenValidator.Validate(token, jwks, Parameters(), now);

        Assert.Equal("873d1a98-23ef-42be-a14c-f577674fd349", result.Subject);
        Assert.Equal(Issuer, result.Issuer);
        Assert.Contains(ClientId, result.Audiences);
        Assert.Equal(Nonce, result.Nonce);
        Assert.Equal(MtsAcr.Standard, result.Acr);
        Assert.Equal("2", result.AcrRaw);
        Assert.Equal([MtsAmr.SimPush], result.AuthenticationMethods);
        Assert.Equal(["SIM_OK"], result.AuthenticationMethodsRaw);
    }

    [Fact]
    public void Validate_accepts_the_OTP_OK_spelling_of_a_completed_SMS_OTP_leg()
    {
        // The aggregation gateway sends "OTP_OK" (not "SMS_OTP") for a non-MTS subscriber — observed on
        // Tele2. Rejecting the token over it discards a verification the subscriber already completed.
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var claims = ValidClaims(now);
        claims["amr"] = new[] { "OTP_OK" };
        var token = SignIdToken(rsa, "rsa1", claims);

        var result = IdTokenValidator.Validate(token, jwks, Parameters(), now);

        Assert.Equal([MtsAmr.SmsOtp], result.AuthenticationMethods);
        Assert.Equal(["OTP_OK"], result.AuthenticationMethodsRaw);
    }

    [Fact]
    public void Validate_keeps_an_unmapped_amr_instead_of_discarding_a_valid_token()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var claims = ValidClaims(now);
        claims["amr"] = new[] { "SIM_OK", "TELEPATHY_OK" }; // one mapped, one the SDK doesn't map
        var token = SignIdToken(rsa, "rsa1", claims);

        var result = IdTokenValidator.Validate(token, jwks, Parameters(), now);

        Assert.Equal([MtsAmr.SimPush, MtsAmr.Unknown], result.AuthenticationMethods);
        Assert.Equal(["SIM_OK", "TELEPATHY_OK"], result.AuthenticationMethodsRaw);
    }

    [Fact]
    public void Validate_surfaces_the_raw_acr_and_rejects_an_unmapped_one_against_acr_values()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var claims = ValidClaims(now);
        claims["acr"] = "9"; // an unmapped trust level is not one of the levels we asked for
        var token = SignIdToken(rsa, "rsa1", claims);

        var ex = Assert.Throws<MtsIdTokenValidationException>(() => IdTokenValidator.Validate(token, jwks, Parameters(), now));
        Assert.Contains("acr_values", ex.Message);

        // …but with no acr_values requested there is nothing to contradict, so the token stands.
        var result = IdTokenValidator.Validate(token, jwks, Parameters() with { ExpectedAcrValues = null }, now);
        Assert.Null(result.Acr);
        Assert.Equal("9", result.AcrRaw);
    }

    [Fact]
    public void Validate_rejects_a_tampered_signature()
    {
        var now = DateTimeOffset.UtcNow;
        using var signer = RSA.Create(2048);
        using var attacker = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(attacker, "rsa1"); // published key != signer
        var token = SignIdToken(signer, "rsa1", ValidClaims(now));

        Assert.Throws<MtsIdTokenValidationException>(() => IdTokenValidator.Validate(token, jwks, Parameters(), now));
    }

    [Fact]
    public void Validate_rejects_nonce_mismatch()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var token = SignIdToken(rsa, "rsa1", ValidClaims(now));

        var p = Parameters() with { ExpectedNonce = "different-nonce" };
        Assert.Throws<MtsIdTokenValidationException>(() => IdTokenValidator.Validate(token, jwks, p, now));
    }

    [Fact]
    public void Validate_rejects_an_expired_token()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var claims = ValidClaims(now);
        claims["exp"] = now.AddMinutes(-10).ToUnixTimeSeconds();
        var token = SignIdToken(rsa, "rsa1", claims);

        Assert.Throws<MtsIdTokenValidationException>(() => IdTokenValidator.Validate(token, jwks, Parameters(), now));
    }

    [Fact]
    public void Validate_rejects_wrong_audience()
    {
        var now = DateTimeOffset.UtcNow;
        using var rsa = RSA.Create(2048);
        var jwks = MtsJsonWebKeySet.ForRsaPublicKey(rsa, "rsa1");
        var claims = ValidClaims(now);
        claims["aud"] = "someone_else";
        var token = SignIdToken(rsa, "rsa1", claims);

        Assert.Throws<MtsIdTokenValidationException>(() => IdTokenValidator.Validate(token, jwks, Parameters(), now));
    }
}
