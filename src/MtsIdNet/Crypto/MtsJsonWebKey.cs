using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace MtsIdNet.Crypto;

/// <summary>A single RSA JSON Web Key (RFC 7517) — either an MTS verification key or the SP's published key.</summary>
public sealed record MtsJsonWebKey
{
    /// <summary>Key type. Always <c>RSA</c> for Mobile ID.</summary>
    [JsonPropertyName("kty")]
    public string Kty { get; init; } = "RSA";

    /// <summary>Intended key use, e.g. <c>sig</c> (signature).</summary>
    [JsonPropertyName("use")]
    public string? Use { get; init; }

    /// <summary>Key id, matched against the <c>kid</c> in a token header.</summary>
    [JsonPropertyName("kid")]
    public string? Kid { get; init; }

    /// <summary>Signature algorithm, e.g. <c>RS256</c>.</summary>
    [JsonPropertyName("alg")]
    public string? Alg { get; init; }

    /// <summary>RSA modulus, base64url-encoded big-endian.</summary>
    [JsonPropertyName("n")]
    public string? N { get; init; }

    /// <summary>RSA public exponent, base64url-encoded big-endian.</summary>
    [JsonPropertyName("e")]
    public string? E { get; init; }

    /// <summary>Materializes an <see cref="RSA"/> public key from this JWK.</summary>
    /// <exception cref="MtsIdTokenValidationException">The key is not a usable RSA public key.</exception>
    public RSA ToRsa()
    {
        if (!string.Equals(Kty, "RSA", StringComparison.Ordinal) || string.IsNullOrEmpty(N) || string.IsNullOrEmpty(E))
        {
            throw new MtsIdTokenValidationException("JWK is not a usable RSA public key (missing kty/n/e).");
        }

        var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = Base64Url.Decode(N!), Exponent = Base64Url.Decode(E!) });
        return rsa;
    }

    /// <summary>Builds a public JWK from an RSA key — for publishing the SP's JWKS that MTS fetches.</summary>
    /// <param name="rsa">The RSA key (only public parameters are exported).</param>
    /// <param name="kid">The key id; must match the <c>kid</c> used when signing/encrypting.</param>
    /// <param name="use">Key use: <c>sig</c> (request signing) or <c>enc</c> (KYC). Defaults to <c>sig</c>.</param>
    public static MtsJsonWebKey FromRsaPublicKey(RSA rsa, string kid, string use = "sig")
    {
        if (rsa is null)
        {
            throw new ArgumentNullException(nameof(rsa));
        }

        var p = rsa.ExportParameters(includePrivateParameters: false);
        return new MtsJsonWebKey
        {
            Kty = "RSA",
            Use = use,
            Alg = string.Equals(use, "enc", StringComparison.Ordinal) ? "RSA-OAEP" : "RS256",
            Kid = kid,
            N = Base64Url.Encode(p.Modulus!),
            E = Base64Url.Encode(p.Exponent!)
        };
    }

    /// <summary>The first key with <c>"use":"enc"</c>, or the sole key if there is exactly one. Used for KYC encryption.</summary>
    public static MtsJsonWebKey? FindEncryptionKey(MtsJsonWebKeySet set) =>
        set.Keys.FirstOrDefault(k => string.Equals(k.Use, "enc", StringComparison.Ordinal))
        ?? (set.Keys.Count == 1 ? set.Keys[0] : null);
}

/// <summary>A JSON Web Key Set (RFC 7517) — the <c>{ "keys": [ … ] }</c> document at a JWKS endpoint.</summary>
public sealed record MtsJsonWebKeySet
{
    /// <summary>The keys in the set.</summary>
    [JsonPropertyName("keys")]
    public IReadOnlyList<MtsJsonWebKey> Keys { get; init; } = [];

    /// <summary>Finds the key with the given <paramref name="kid"/>, or null.</summary>
    public MtsJsonWebKey? FindByKid(string? kid) =>
        string.IsNullOrEmpty(kid) ? null : Keys.FirstOrDefault(k => string.Equals(k.Kid, kid, StringComparison.Ordinal));

    /// <summary>Serializes the set to its JWKS JSON representation (for publishing the SP key set).</summary>
    public string ToJson() => JsonSerializer.Serialize(this, MtsIdJson.Options);

    /// <summary>A single-key set built from an RSA public key — the SP's published JWKS.</summary>
    public static MtsJsonWebKeySet ForRsaPublicKey(RSA rsa, string kid) =>
        new() { Keys = [MtsJsonWebKey.FromRsaPublicKey(rsa, kid)] };
}
