using System.Security.Cryptography;
using System.Text;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// test-key-ecc-p256 of RFC 9421 (B.1.3), whose private half is published
// there, and new keys for the files of a test.
internal static class SignedCallTestKeys
{
    public const string PublicPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lf
        w0EkjqF7xB4FivAxzic30tMM4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
        -----END PUBLIC KEY-----

        """;

    public const string PrivatePem = """
        -----BEGIN EC PRIVATE KEY-----
        MHcCAQEEIFKbhfNZfpDsW43+0+JjUr9K+bTeuxopu653+hBaXGA7oAoGCCqGSM49
        AwEHoUQDQgAEqIVYZVLCrPZHGHjP17CTW0/+D9Lfw0EkjqF7xB4FivAxzic30tMM
        4GF+hR6Dxh71Z50VGGdldkkDXZCnTNnoXQ==
        -----END EC PRIVATE KEY-----

        """;

    public static SignedCallSigningKey Private(string caller)
    {
        Assert.Null(
            SignedCallPem.ReadPrivateKey(
                Encoding.ASCII.GetBytes(PrivatePem),
                caller,
                out SignedCallSigningKey? key
            )
        );
        return key!;
    }

    public static SignedCallPublicKey Public(string caller)
    {
        Assert.Null(
            SignedCallPem.ReadPublicKeys(
                Encoding.ASCII.GetBytes(PublicPem),
                caller,
                _ => false,
                out SignedCallPublicKey[] keys
            )
        );
        return Assert.Single(keys);
    }

    public static (string Private, string Public) New()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (
            key.ExportPkcs8PrivateKeyPem() + "\n",
            key.ExportSubjectPublicKeyInfoPem() + "\n"
        );
    }
}
