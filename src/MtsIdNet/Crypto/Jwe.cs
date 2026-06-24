using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MtsIdNet.Crypto;

/// <summary>
/// Minimal JWE (RFC 7516) compact encryption with <c>alg=RSA-OAEP</c> + <c>enc=A256GCM</c> — the scheme
/// Mobile ID uses for the encrypted <c>kyc-match-split</c> request/response bodies. A256GCM relies on
/// <c>System.Security.Cryptography.AesGcm</c>, which is in-box only on net8.0+; on netstandard2.0 these
/// throw <see cref="PlatformNotSupportedException"/>.
/// </summary>
internal static class Jwe
{
    private const string Header = "{\"alg\":\"RSA-OAEP\",\"enc\":\"A256GCM\"}";

    public static string Encrypt(string plaintext, RSA recipientPublicKey)
    {
#if NETSTANDARD2_0
        _ = plaintext; _ = recipientPublicKey;
        throw new PlatformNotSupportedException(
            "JWE A256GCM (KYC) requires .NET 8 or newer (System.Security.Cryptography.AesGcm is unavailable on netstandard2.0).");
#else
        var protectedHeader = Base64Url.EncodeUtf8(Header);
        var aad = Encoding.ASCII.GetBytes(protectedHeader);

        var cek = RandomNumberGenerator.GetBytes(32); // A256GCM content-encryption key
        var iv = RandomNumberGenerator.GetBytes(12);
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var ciphertext = new byte[plainBytes.Length];
        var tag = new byte[16];

        using (var aes = new AesGcm(cek, tag.Length))
        {
            aes.Encrypt(iv, plainBytes, ciphertext, tag, aad);
        }

        var encryptedKey = recipientPublicKey.Encrypt(cek, RSAEncryptionPadding.OaepSHA1);

        return string.Join(".",
            protectedHeader,
            Base64Url.Encode(encryptedKey),
            Base64Url.Encode(iv),
            Base64Url.Encode(ciphertext),
            Base64Url.Encode(tag));
#endif
    }

    public static string Decrypt(string compactJwe, RSA recipientPrivateKey)
    {
#if NETSTANDARD2_0
        _ = compactJwe; _ = recipientPrivateKey;
        throw new PlatformNotSupportedException(
            "JWE A256GCM (KYC) requires .NET 8 or newer (System.Security.Cryptography.AesGcm is unavailable on netstandard2.0).");
#else
        var parts = compactJwe.Trim().Split('.');
        if (parts.Length != 5)
        {
            throw new MtsIdProtocolException("KYC response is not a well-formed compact JWE (expected five parts).");
        }

        var cek = recipientPrivateKey.Decrypt(Base64Url.Decode(parts[1]), RSAEncryptionPadding.OaepSHA1);
        var iv = Base64Url.Decode(parts[2]);
        var ciphertext = Base64Url.Decode(parts[3]);
        var tag = Base64Url.Decode(parts[4]);
        var aad = Encoding.ASCII.GetBytes(parts[0]);
        var plaintext = new byte[ciphertext.Length];

        using (var aes = new AesGcm(cek, tag.Length))
        {
            aes.Decrypt(iv, ciphertext, tag, plaintext, aad);
        }

        return Encoding.UTF8.GetString(plaintext);
#endif
    }

    /// <summary>True when JWE (KYC) is available on the current runtime (net8.0+).</summary>
    public static bool IsSupported =>
#if NETSTANDARD2_0
        false;
#else
        true;
#endif

    public static JsonElement ParseJson(string json) => JsonDocument.Parse(json).RootElement.Clone();
}
