using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MtsIdNet.Crypto;

/// <summary>A decoded JWT: its raw header/payload JSON, the signing input, and the signature bytes.</summary>
internal readonly struct DecodedJwt(string headerJson, string payloadJson, string signingInput, byte[] signature)
{
    public string HeaderJson { get; } = headerJson;
    public string PayloadJson { get; } = payloadJson;
    public string SigningInput { get; } = signingInput;
    public byte[] Signature { get; } = signature;

    public JsonElement Header => JsonDocument.Parse(HeaderJson).RootElement;
    public JsonElement Payload => JsonDocument.Parse(PayloadJson).RootElement;
}

/// <summary>
/// Minimal RS256 JOSE (RFC 7515/7519) over the in-box <see cref="RSA"/> — the only algorithm Mobile ID
/// uses. Kept dependency-free so the SDK stays light (no Microsoft.IdentityModel chain).
/// </summary>
internal static class Jose
{
    /// <summary>Signs <paramref name="payload"/> as a compact RS256 JWT with the given <paramref name="kid"/> header.</summary>
    public static string SignRs256(IReadOnlyDictionary<string, object?> payload, string kid, RSA rsa)
    {
        var header = new Dictionary<string, object?> { ["alg"] = "RS256", ["kid"] = kid, ["typ"] = "JWT" };
        var signingInput =
            Base64Url.EncodeUtf8(JsonSerializer.Serialize(header)) + "." +
            Base64Url.EncodeUtf8(JsonSerializer.Serialize(payload));

        var signature = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return signingInput + "." + Base64Url.Encode(signature);
    }

    /// <summary>Splits a compact JWT into its parts. Throws <see cref="MtsIdTokenValidationException"/> if malformed.</summary>
    public static DecodedJwt Decode(string jwt)
    {
        var parts = jwt.Split('.');
        if (parts.Length != 3)
        {
            throw new MtsIdTokenValidationException("Token is not a well-formed compact JWT (expected three dot-separated parts).");
        }

        try
        {
            return new DecodedJwt(
                Base64Url.DecodeUtf8(parts[0]),
                Base64Url.DecodeUtf8(parts[1]),
                parts[0] + "." + parts[1],
                Base64Url.Decode(parts[2]));
        }
        catch (FormatException ex)
        {
            throw new MtsIdTokenValidationException("Token contains invalid base64url: " + ex.Message);
        }
    }

    /// <summary>Verifies an RS256 signature over the decoded token's signing input.</summary>
    public static bool VerifyRs256(DecodedJwt token, RSA rsa) =>
        rsa.VerifyData(Encoding.ASCII.GetBytes(token.SigningInput), token.Signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
}
