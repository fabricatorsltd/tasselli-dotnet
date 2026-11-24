using System.Security.Cryptography;
using System.Text;
using Fabricators.Detection.Crypto;

namespace Fabricators.Integrations.Tests;

// The operator escrow export: readable with any recipient private key,
// never with the decoy key or a stranger's key, and tamper evident.
public sealed class RegistryEscrowTests
{
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes(
        "[{\"id\":\"9d4e2a7b-1c3f-4e58-8b6a-0f2e4d6c8a1b\",\"plantedSecret\":\"x\"}]"
    );

    private const string KnownScalar =
        "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721";

    private const string KnownFile =
        "ZmFiLWRlY295LWVzY3Jvdy8xCi0+IHAyNTYgQktlZU1haFV0TGE0V09scGlt"
        + "cDYyS0xKZHlZajJDMkw1MDdKZnh1elJCaTZSaFNaZXlaTEZGdTJ2QzBLaWhK"
        + "Q0tvRkFPKy8xb0N5cFdiWUVZQWFuOFVJPQp1Vjgxc1d0VU1idU5zbUtEd1BJ"
        + "a0ZIV0Q0WHdaVnh4elUzUFJ6U0xDVjZBcWc5NlRKUk52UCttUk1KUlJSSlVW"
        + "RDFneDRPMDk3ZWlGQWsyMgotLS0gZDhmWnZjSzhhblg4Y2tGWVpVZFM1NnRD"
        + "OXlYQUl3NDIyOGZlTnZmcHpYRT0KtntYGqRizcoaDYc+esg/mqD3rR1CW14z"
        + "J7Jmzx1dmWnTdLvCEL5C8w6j9sMu1BYaaJ+nycaMrouMYz3nX3i2ODxFox+2"
        + "DAeH+PazE/M1x0/og479hayRKVezfi7570Q=";

    [Fact]
    public void EveryRecipientDecrypts()
    {
        using var first = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [
                first.ExportSubjectPublicKeyInfoPem(),
                second.ExportSubjectPublicKeyInfoPem(),
            ]
        );

        Assert.Equal(Plaintext, RegistryEscrow.Decrypt(file, first));
        Assert.Equal(Plaintext, RegistryEscrow.Decrypt(file, second));
    }

    [Fact]
    public void HeaderFollowsTheDocumentedLayout()
    {
        using var first = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var second = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);

        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [
                first.ExportSubjectPublicKeyInfoPem(),
                second.ExportSubjectPublicKeyInfoPem(),
            ]
        );
        string text = Encoding.ASCII.GetString(file);
        string[] lines = text[
            ..(text.IndexOf("\n--- ", StringComparison.Ordinal) + 1)
        ]
            .TrimEnd('\n')
            .Split('\n');
        int headerLength =
            text.IndexOf(
                '\n',
                text.IndexOf("\n--- ", StringComparison.Ordinal) + 1
            ) + 1;

        Assert.Equal("fab-decoy-escrow/1", lines[0]);
        Assert.Equal(5, lines.Length);
        Assert.Matches(
            "^-> p256 [A-Za-z0-9+/]{86}[A-Za-z0-9+/=]{2}$",
            lines[1]
        );
        Assert.Equal(80, lines[2].Length);
        Assert.StartsWith("-> p256 ", lines[3], StringComparison.Ordinal);
        Assert.Equal(headerLength + 28 + Plaintext.Length, file.Length);
        Assert.NotEqual(
            file,
            RegistryEscrow.Encrypt(
                Plaintext,
                [first.ExportSubjectPublicKeyInfoPem()]
            )
        );
    }

    [Fact]
    public void NonRecipientAndDecoyKeysFail()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        using var stranger = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [recipient.ExportSubjectPublicKeyInfoPem()]
        );
        // The decoy key taken as a P-256 private scalar: it is never an
        // input of the export, so it opens nothing.
        using ECDiffieHellman decoy = ScalarKey([
            .. DetectionTestTime.Key(0x40),
        ]);

        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(file, stranger)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(file, decoy)
        );
    }

    [Fact]
    public void TamperedFilesFail()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [recipient.ExportSubjectPublicKeyInfoPem()]
        );
        int macLine = Encoding
            .ASCII.GetString(file)
            .IndexOf("\n--- ", StringComparison.Ordinal);
        int[] positions =
        [
            3,
            macLine - 10,
            macLine - 60,
            macLine + 8,
            file.Length - Plaintext.Length - 20,
            file.Length - 1,
        ];

        foreach (int position in positions)
        {
            byte[] tampered = [.. file];
            tampered[position] = (byte)(
                tampered[position] == (byte)'A' ? 'B' : 'A'
            );
            Assert.ThrowsAny<CryptographicException>(() =>
                RegistryEscrow.Decrypt(tampered, recipient)
            );
        }
        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(file.AsSpan(0, file.Length - 1), recipient)
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(file.AsSpan(0, macLine), recipient)
        );
    }

    // A stanza moved from another export does not pass the header MAC.
    [Fact]
    public void StanzasCannotBeSpliced()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        string pem = recipient.ExportSubjectPublicKeyInfoPem();
        string first = Encoding.ASCII.GetString(
            RegistryEscrow.Encrypt(Plaintext, [pem])
        );
        string second = Encoding.ASCII.GetString(
            RegistryEscrow.Encrypt(Encoding.UTF8.GetBytes("[]"), [pem])
        );
        string[] a = first.Split('\n');
        string[] b = second.Split('\n');
        a[1] = b[1];
        a[2] = b[2];

        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(
                Encoding.ASCII.GetBytes(string.Join('\n', a)),
                recipient
            )
        );
    }

    [Fact]
    public void RecipientsMustBeP256PublicKeys()
    {
        using var p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var p384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);
        string[] refused =
        [
            p256.ExportECPrivateKeyPem(),
            p256.ExportPkcs8PrivateKeyPem(),
            p384.ExportSubjectPublicKeyInfoPem(),
            rsa.ExportSubjectPublicKeyInfoPem(),
            "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----",
            "not a key",
        ];

        foreach (string pem in refused)
        {
            ArgumentException exception = Assert.Throws<ArgumentException>(() =>
                RegistryEscrow.Encrypt(Plaintext, [pem])
            );
            Assert.DoesNotContain(
                "PRIVATE",
                exception.Message,
                StringComparison.Ordinal
            );
        }
        Assert.Throws<ArgumentException>(() =>
            RegistryEscrow.Encrypt(Plaintext, [])
        );
        Assert.Throws<ArgumentException>(() =>
            RegistryEscrow.Encrypt(Plaintext, default)
        );
        using ECDiffieHellman accepted = RegistryEscrow.Recipient(
            p256.ExportSubjectPublicKeyInfoPem()
        );
        Assert.Equal(256, accepted.KeySize);
    }

    [Fact]
    public async Task WriteAsyncWritesTheFile()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        using var output = new MemoryStream();

        await RegistryEscrow.WriteAsync(
            output,
            Plaintext,
            [recipient.ExportSubjectPublicKeyInfoPem()],
            CancellationToken.None
        );

        Assert.Equal(
            Plaintext,
            RegistryEscrow.Decrypt(output.ToArray(), recipient)
        );
    }

    // A file written by this version must keep opening: the recipient
    // private scalar is a test value, the file was produced once.
    [Fact]
    public void KnownFileStillOpens()
    {
        using ECDiffieHellman recipient = ScalarKey(
            Convert.FromHexString(KnownScalar)
        );

        Assert.Equal(
            Plaintext,
            RegistryEscrow.Decrypt(
                Convert.FromBase64String(KnownFile),
                recipient
            )
        );
    }

    private static ECDiffieHellman ScalarKey(byte[] scalar)
    {
        // Derive the public point with a throwaway ECDSA import when the
        // platform needs Q; ECDH and ECDSA share the curve arithmetic.
        using var signer = ECDsa.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                D = scalar,
            }
        );
        ECParameters parameters = signer.ExportParameters(true);
        return ECDiffieHellman.Create(parameters);
    }
}
