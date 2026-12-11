using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;

namespace Tasselli.Integrations.Tests;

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
        "ZmFiLWRlY295LWVzY3Jvdy8xCi0+IHAyNTYgQkVJcmxkUTM2eUtPaTUrL3NZNEFS"
        + "MjhsMlBxeUdnQ1lyYk5IR296WUhsUnhUd1JsK3FnYkN3K2tKY1hQN0gyS1JjWGQ3"
        + "NWZlRjFtQUlDd3FKcmd5NE04PQpaMFBpVm9aSHpzaDcrc2ZHYUI1b1FuczlwamUx"
        + "N21FTUFWOURieGlwbFBXY3hiZUgyRDBHRzM1Zk1VZE5TODlZU0ErRWJ0NUErWTNC"
        + "c0g1cwotLS0gUFgyOStSNmRCRTdrSW1XTitDMUV2YWdhZWRWRjNQOW5vMnFsN1Qz"
        + "RVN3bz0KKEd7+Gv080gOOdUPwFOyyVkq5NTAPksGv49osr+R2w9vJASL/v2iItP5"
        + "ta6+HqyzD87YX9lz8/1OP5di0lNEWqksV1uUtty8BKY0i+1Il+q0WqJYtjWvWbWT"
        + "4pNG1AUDgttkVJwavvCXe7GJQgOzMzNz8A1r0NyEnJbuks62DzzEr8Cr/ZmXSil6"
        + "A2Z/U9hAF2x+O5Ckr64BBNSNG7E6JS1JdvSigeTgdtev95Xuyen/bPO+6Z80sTHj"
        + "1ZY0zeIskVmK2oOcx9YhxSGa4Wg2+rSLLM2/+v9NQw4rTt2rTmbDmESH4bwTHt61"
        + "KE+vvZPSpEgcBK2wuVRiPbmoSFs1rcU+4T5qiCFfIfwzBMH9ppC4c6ExDHFS81ac"
        + "nj+2wqGafRWyfB9aq0Z8LRAm8p2JwDmX9ANRP84D3Qtn1vOd590yPapjzJ71t6s3"
        + "XDLZQVclWbVIpEF2Lkz/AnGt/BS/2BKdxWehTq/S130QyjFxabwV5gfAb3X6MQqL"
        + "+OKno9XSqOSFG+6Bxcn+SS4ugWmjlluySmvIXm7X2XG0v61D0q+6VN3A2K6R2D6f"
        + "SHaH//I+4huZCNa6ZaKyh1jJmp9JkRXgKUJ6HCK3RjlYB2+Cg+pyInWBbkgjppze"
        + "y63zSNAfpSEmSPqz8Hd/UytReqiP47rXdUiHqAkhRO6ddvva8Z3Y/6H54t+KRilF"
        + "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"
        + "4Hk=";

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
        Assert.Equal(headerLength + 28 + 4096, file.Length);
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
            file.Length - 4096 - 20,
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
        Assert.Throws<ArgumentException>(() =>
            RegistryEscrow.Recipient(p384.ExportSubjectPublicKeyInfoPem())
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

    [Fact]
    public void PaddingHidesTheRegistrySize()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        string pem = recipient.ExportSubjectPublicKeyInfoPem();
        byte[] small = RegistryEscrow.Encrypt([], [pem]);
        byte[] full = RegistryEscrow.Encrypt(new byte[4092], [pem]);
        byte[] larger = RegistryEscrow.Encrypt(new byte[4093], [pem]);

        Assert.Equal(small.Length, full.Length);
        Assert.Equal(small.Length + 16384 - 4096, larger.Length);
        Assert.Empty(RegistryEscrow.Decrypt(small, recipient));
        Assert.Equal(new byte[4093], RegistryEscrow.Decrypt(larger, recipient));
    }

    [Fact]
    public void OffCurveEphemeralPointIsRejected()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        string[] lines = Encoding
            .ASCII.GetString(
                RegistryEscrow.Encrypt(
                    Plaintext,
                    [recipient.ExportSubjectPublicKeyInfoPem()]
                )
            )
            .Split('\n');
        byte[] point = new byte[65];
        point[0] = 4;
        point[32] = 1;
        point[64] = 1;
        lines[1] = "-> p256 " + Convert.ToBase64String(point);

        Assert.ThrowsAny<CryptographicException>(() =>
            RegistryEscrow.Decrypt(
                Encoding.ASCII.GetBytes(string.Join('\n', lines)),
                recipient
            )
        );
    }

    [Fact]
    public void NonP256PrivateKeyIsRefused()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        using var p384 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [recipient.ExportSubjectPublicKeyInfoPem()]
        );

        CryptographicException exception =
            Assert.Throws<CryptographicException>(() =>
                DecoyRegistryEscrow.Decrypt(file, p384)
            );
        Assert.Contains("P-256", exception.Message, StringComparison.Ordinal);
        Assert.Throws<CryptographicException>(() =>
            RegistryEscrow.Decrypt(file, p384)
        );
    }

    [Fact]
    public void PublicRecoveryReturnsTheEntries()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        DecoyEntry entry = new(
            Guid.NewGuid(),
            DecoyKind.Credential,
            "tenant-a",
            1,
            DetectionTestTime.Start
        )
        {
            CredentialSelector = new string('a', 32),
            PlantedSecret =
                "fpat_" + new string('a', 32) + "." + new string('b', 43),
        };
        byte[] file = RegistryEscrow.Encrypt(
            RegistryPlaintext.Encode([entry]),
            [recipient.ExportSubjectPublicKeyInfoPem()]
        );

        DecoyEntry recovered = Assert.Single(
            DecoyRegistryEscrow.Decrypt(file, recipient)
        );
        Assert.Equal(entry.CreatedAt, recovered.CreatedAt);
        Assert.Equal(entry, recovered);
        using var stranger = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            DecoyRegistryEscrow.Decrypt(file, stranger)
        );
    }

    // A malformed header is a rejected file, not a key that opens nothing.
    [Fact]
    public void MalformedHeadersAreRejectedBeforeAnyStanzaIsTried()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        using var stranger = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        string[] lines = Encoding
            .ASCII.GetString(
                RegistryEscrow.Encrypt(
                    Plaintext,
                    [recipient.ExportSubjectPublicKeyInfoPem()]
                )
            )
            .Split('\n');
        byte[] point = Convert.FromBase64String(lines[1]["-> p256 ".Length..]);
        point[0] = 3;
        string[][] malformed =
        [
            [lines[0], .. lines[3..]],
            [
                lines[0],
                "-> P256 " + lines[1]["-> p256 ".Length..],
                .. lines[2..],
            ],
            [
                lines[0],
                "-> p256 " + Convert.ToBase64String(point),
                .. lines[2..],
            ],
            [lines[0], lines[1], lines[2] + "\t", .. lines[3..]],
            [lines[0], lines[1], "*" + lines[2][1..], .. lines[3..]],
        ];

        foreach (string[] file in malformed)
        {
            AssertRejected(
                Encoding.ASCII.GetBytes(string.Join('\n', file)),
                stranger
            );
        }
    }

    // Past the stanzas, a bad MAC or a body too short for a length is a
    // rejected file, not a payload tag failure.
    [Fact]
    public void ABadMacOrAShortBodyIsRejected()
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
        int headerEnd = Array.IndexOf(file, (byte)'\n', macLine + 1) + 1;
        byte[] badMac = [.. file];
        badMac[macLine + 8] = (byte)(
            badMac[macLine + 8] == (byte)'A' ? 'B' : 'A'
        );

        AssertRejected(badMac, recipient);
        AssertRejected(file.AsSpan(0, headerEnd + 30).ToArray(), recipient);
    }

    [Fact]
    public void OutOfRangeLengthPrefixesAreRejected()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] padded = new byte[4096];
        BinaryPrimitives.WriteInt32BigEndian(padded, 4092);
        Assert.Equal(
            new byte[4092],
            RegistryEscrow.Decrypt(Seal(recipient, padded), recipient)
        );

        foreach (int length in new[] { 4093, -1 })
        {
            BinaryPrimitives.WriteInt32BigEndian(padded, length);
            AssertRejected(Seal(recipient, padded), recipient);
        }
    }

    // A payload of only the length prefix is an empty registry; one byte
    // less cannot hold the prefix.
    [Fact]
    public void APayloadOfOnlyTheLengthPrefixOpens()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );

        Assert.Empty(
            RegistryEscrow.Decrypt(Seal(recipient, new byte[4]), recipient)
        );
        AssertRejected(Seal(recipient, new byte[3]), recipient);
    }

    // A tilde is printable ASCII: the header passes and the stanzas are
    // tried; DEL is not, and the file is rejected first.
    [Fact]
    public void ATildeInTheHeaderIsPrintable()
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
        int macLine = Encoding
            .ASCII.GetString(file)
            .IndexOf("\n--- ", StringComparison.Ordinal);
        byte[] tilde = [.. file];
        tilde[macLine + 8] = (byte)'~';
        byte[] delete = [.. file];
        delete[macLine + 8] = 0x7f;

        CryptographicException tried = Assert.Throws<CryptographicException>(
            () =>
                RegistryEscrow.Decrypt(tilde, stranger)
        );
        Assert.Equal("No escrow stanza opens with this key.", tried.Message);
        AssertRejected(delete, stranger);
    }

    // Beyond the largest bucket the payload pads to the next multiple of it.
    [Fact]
    public void PlaintextsBeyondTheLastBucketPadToItsMultiples()
    {
        const int Cap = DecoyRegistryCipher.MaximumPlaintextBytes;
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        string pem = recipient.ExportSubjectPublicKeyInfoPem();
        byte[] small = RegistryEscrow.Encrypt([], [pem]);

        foreach (int length in new[] { Cap - 3, 2 * Cap - 4 })
        {
            byte[] plaintext = RandomNumberGenerator.GetBytes(length);
            byte[] file = RegistryEscrow.Encrypt(plaintext, [pem]);

            Assert.Equal(small.Length - 4096 + 2 * Cap, file.Length);
            Assert.True(
                plaintext
                    .AsSpan()
                    .SequenceEqual(RegistryEscrow.Decrypt(file, recipient))
            );
        }
    }

    // Some platforms name P-256 by friendly name only: that name is
    // accepted, another 256-bit curve is not.
    [Fact]
    public void TheCurveIsAlsoKnownByItsFriendlyName()
    {
        using var recipient = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] file = RegistryEscrow.Encrypt(
            Plaintext,
            [recipient.ExportSubjectPublicKeyInfoPem()]
        );
        using var named = new RenamedCurveKey(
            recipient.ExportParameters(true),
            "nistP256"
        );
        using var other = new RenamedCurveKey(
            recipient.ExportParameters(true),
            "brainpoolP256r1"
        );

        Assert.Equal(Plaintext, RegistryEscrow.Decrypt(file, named));
        CryptographicException exception =
            Assert.Throws<CryptographicException>(() =>
                RegistryEscrow.Decrypt(file, other)
            );
        Assert.Contains("P-256", exception.Message, StringComparison.Ordinal);
    }

    private static void AssertRejected(byte[] file, ECDiffieHellman key)
    {
        CryptographicException exception =
            Assert.Throws<CryptographicException>(() =>
                RegistryEscrow.Decrypt(file, key)
            );
        Assert.Equal("The escrow file is rejected.", exception.Message);
    }

    // A one-recipient file sealed from the documented layout around a
    // padded payload the writer never produces.
    private static byte[] Seal(ECDiffieHellman recipient, byte[] padded)
    {
        byte[] fileKey = RandomNumberGenerator.GetBytes(32);
        using var ephemeral = ECDiffieHellman.Create(
            ECCurve.NamedCurves.nistP256
        );
        byte[] ephemeralPoint = Point(ephemeral);
        byte[] wrapKey = HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            ephemeral.DeriveRawSecretAgreement(recipient.PublicKey),
            32,
            [],
            [
                .. "fab-decoy-escrow/1/p256"u8,
                .. ephemeralPoint,
                .. Point(recipient),
            ]
        );
        byte[] wrapped = new byte[60];
        RandomNumberGenerator.Fill(wrapped.AsSpan(0, 12));
        using var wrap = new AesGcm(wrapKey, 16);
        wrap.Encrypt(
            wrapped.AsSpan(0, 12),
            fileKey,
            wrapped.AsSpan(12, 32),
            wrapped.AsSpan(44)
        );
        string header =
            "fab-decoy-escrow/1\n-> p256 "
            + Convert.ToBase64String(ephemeralPoint)
            + "\n"
            + Convert.ToBase64String(wrapped)
            + "\n---";
        byte[] mac = HMACSHA256.HashData(
            Derive(fileKey, "fab-decoy-escrow/1/header"),
            Encoding.ASCII.GetBytes(header)
        );
        byte[] headerBytes = Encoding.ASCII.GetBytes(
            header + " " + Convert.ToBase64String(mac) + "\n"
        );
        byte[] body = new byte[12 + padded.Length + 16];
        RandomNumberGenerator.Fill(body.AsSpan(0, 12));
        using var payload = new AesGcm(
            Derive(fileKey, "fab-decoy-escrow/1/payload"),
            16
        );
        payload.Encrypt(
            body.AsSpan(0, 12),
            padded,
            body.AsSpan(12, padded.Length),
            body.AsSpan(12 + padded.Length),
            headerBytes
        );
        return [.. headerBytes, .. body];
    }

    private static byte[] Derive(byte[] fileKey, string label) =>
        HKDF.DeriveKey(
            HashAlgorithmName.SHA256,
            fileKey,
            32,
            [],
            Encoding.ASCII.GetBytes(label)
        );

    private static byte[] Point(ECDiffieHellman key)
    {
        ECPoint q = key.ExportParameters(false).Q;
        return [4, .. q.X!, .. q.Y!];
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

    // A P-256 key that reports its curve under another OID and the given
    // friendly name.
    private sealed class RenamedCurveKey : ECDiffieHellman
    {
        private readonly ECDiffieHellman _inner;
        private readonly string _name;

        public override ECDiffieHellmanPublicKey PublicKey => _inner.PublicKey;

        public RenamedCurveKey(ECParameters parameters, string name)
        {
            _inner = ECDiffieHellman.Create(parameters);
            _name = name;
            KeySizeValue = 256;
        }

        public override ECParameters ExportParameters(
            bool includePrivateParameters
        )
        {
            ECParameters parameters = _inner.ExportParameters(
                includePrivateParameters
            );
            parameters.Curve = ECCurve.CreateFromOid(new Oid("1.2.3.4", _name));
            return parameters;
        }

        public override byte[] DeriveRawSecretAgreement(
            ECDiffieHellmanPublicKey otherPartyPublicKey
        ) => _inner.DeriveRawSecretAgreement(otherPartyPublicKey);

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
