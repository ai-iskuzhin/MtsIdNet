using System.Text;

namespace MtsIdNet.Crypto;

/// <summary>Base64url (RFC 7515 §2) encode/decode without padding — the JOSE wire encoding.</summary>
internal static class Base64Url
{
    public static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string EncodeUtf8(string value) => Encode(Encoding.UTF8.GetBytes(value));

    public static byte[] Decode(string value)
    {
        var s = value.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }

        return Convert.FromBase64String(s);
    }

    public static string DecodeUtf8(string value) => Encoding.UTF8.GetString(Decode(value));
}
