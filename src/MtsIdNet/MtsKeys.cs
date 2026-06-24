using System.Security.Cryptography;

namespace MtsIdNet;

/// <summary>Helpers for loading the RSA keys the SDK signs/decrypts with.</summary>
public static class MtsKeys
{
    /// <summary>
    /// Loads an RSA key from PEM (PKCS#1 or PKCS#8, private or public). Available on net8.0+; on
    /// netstandard2.0 (no <c>RSA.ImportFromPem</c>) build the key from <see cref="RSAParameters"/> instead.
    /// </summary>
    /// <param name="pem">The PEM text, including the <c>-----BEGIN …-----</c> armor.</param>
    public static RSA RsaFromPem(string pem)
    {
        if (string.IsNullOrWhiteSpace(pem))
        {
            throw new ArgumentException("PEM text is required.", nameof(pem));
        }

#if NETSTANDARD2_0
        throw new PlatformNotSupportedException(
            "MtsKeys.RsaFromPem requires .NET 8 or newer. On netstandard2.0, construct RSA from RSAParameters " +
            "(or use a PEM parser of your choice) and pass the RSA instance to MtsIdClientOptions.");
#else
        var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa;
#endif
    }
}
