using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class SignedCallKeyTests
{
    [Fact]
    public void Both_halves_have_the_key_id_of_the_rfc()
    {
        const string expected =
            "edge/ydQXMtvbsOsZyFir-Y7A8t7fKEM1gbKPvyFkdpu4fvI";

        Assert.Equal(expected, SignedCallTestKeys.Private("edge").KeyId);
        Assert.Equal(expected, SignedCallTestKeys.Public("edge").KeyId);
    }

    [Fact]
    public void The_public_half_can_be_written_to_the_file_of_a_receiver() =>
        Assert.Equal(
            SignedCallTestKeys.PublicPem.ReplaceLineEndings("\n"),
            SignedCallTestKeys.Private("edge").PublicKeyPem()
        );

    [Fact]
    public void A_private_key_is_read_from_both_kinds_of_block()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.Null(
            Private(
                key.ExportPkcs8PrivateKeyPem(),
                out SignedCallSigningKey? pkcs8
            )
        );
        Assert.Null(
            Private(key.ExportECPrivateKeyPem(), out SignedCallSigningKey? sec1)
        );
        Assert.Equal(pkcs8!.KeyId, sec1!.KeyId);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("none\n")]
    [InlineData("none\r\n")]
    public void None_is_no_key(string text)
    {
        Assert.Null(Public(text, out SignedCallPublicKey[] keys));
        Assert.Empty(keys);
        Assert.NotNull(Private(text, out _));
    }

    [Theory]
    [InlineData("None")]
    [InlineData(" none")]
    [InlineData("none\n\n")]
    [InlineData("none none")]
    [InlineData("\ufeffnone")]
    [InlineData("hello")]
    public void Another_word_is_a_fault(string text) =>
        Assert.Equal(1, Public(text, out _)?.Line);

    [Fact]
    public void One_to_three_public_keys_are_read()
    {
        string[] keys =
        [
            .. Enumerable
                .Range(0, 4)
                .Select(_ => SignedCallTestKeys.New().Public),
        ];

        Assert.Null(Public(keys[0], out SignedCallPublicKey[] one));
        Assert.Null(
            Public(
                "\r\n" + string.Join("\r\n", keys[..3]) + "\n \n",
                out SignedCallPublicKey[] three
            )
        );
        Assert.Single(one);
        Assert.Equal(3, three.Length);
        Assert.Equal(one[0].KeyId, three[0].KeyId);
        Assert.Equal(13, Public(string.Concat(keys), out _)?.Line);
    }

    [Fact]
    public void A_file_with_anything_else_is_a_fault_on_its_line()
    {
        (string secret, string key) = SignedCallTestKeys.New();
        (string otherSecret, string other) = SignedCallTestKeys.New();
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var rsa = RSA.Create(2048);

        // The file of a receiver.
        Faulty(5, Public(key + secret, out _));
        Faulty(1, Public(secret, out _));
        Faulty(5, Public(key + key, out _));
        Faulty(5, Public(key + "hello\n" + other, out _));
        Faulty(1, Public("hello\n" + key, out _));
        Faulty(5, Public(key + other[..60], out _));
        Faulty(5, Public(key + "none\n", out _));
        Faulty(1, Public(p384.ExportSubjectPublicKeyInfoPem(), out _));
        Faulty(1, Public(rsa.ExportSubjectPublicKeyInfoPem(), out _));
        Faulty(0, Public("\n", out _));
        // The file of a caller.
        Faulty(1, Private(key, out _));
        Faulty(6, Private(secret + otherSecret, out _));
        Faulty(6, Private(secret + "hello", out _));
        Faulty(1, Private("hello\n" + secret, out _));
        Faulty(1, Private(p384.ExportPkcs8PrivateKeyPem(), out _));
        Faulty(1, Private(p384.ExportECPrivateKeyPem(), out _));
        Faulty(1, Private(rsa.ExportPkcs8PrivateKeyPem(), out _));
        Faulty(1, Private(secret[..80], out _));
        Faulty(0, Private(" ", out _));

        static void Faulty(int line, SignedCallFileFault? fault)
        {
            Assert.NotNull(fault);
            Assert.Equal(line, fault.Line);
        }
    }

    [Fact]
    public void A_key_that_is_no_point_of_the_curve_is_a_fault()
    {
        byte[] der = Der(SignedCallTestKeys.PublicPem);
        der[^1] ^= 1;

        Assert.Equal(
            1,
            Public(PemEncoding.WriteString("PUBLIC KEY", der), out _)?.Line
        );
    }

    // Its key id would be that of another key.
    [Fact]
    public void A_private_key_with_the_public_half_of_another_is_a_fault()
    {
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters parameters = other.ExportParameters(false);
        byte[] der = Der(SignedCallTestKeys.PrivatePem);
        parameters.Q.X!.CopyTo(der, der.Length - 64);
        parameters.Q.Y!.CopyTo(der, der.Length - 32);

        Assert.Equal(
            1,
            Private(PemEncoding.WriteString("EC PRIVATE KEY", der), out _)?.Line
        );
    }

    [Fact]
    public void More_after_the_key_in_the_same_block_is_a_fault()
    {
        Assert.NotNull(
            Public(
                PemEncoding.WriteString(
                    "PUBLIC KEY",
                    [.. Der(SignedCallTestKeys.PublicPem), 0]
                ),
                out _
            )
        );
        Assert.NotNull(
            Private(
                PemEncoding.WriteString(
                    "EC PRIVATE KEY",
                    [.. Der(SignedCallTestKeys.PrivatePem), 0]
                ),
                out _
            )
        );
    }

    [Fact]
    public void A_fault_never_shows_the_content()
    {
        string secret = SignedCallTestKeys.PrivatePem.ReplaceLineEndings("\n");

        SignedCallFileFault? fault = Public(secret, out _);

        Assert.NotNull(fault);
        Assert.DoesNotContain(
            "MHcC",
            fault.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Root_certificates_are_read_with_text_between_them()
    {
        string first = Certificate("first", authority: true);
        string second = Certificate("second", authority: true);

        Assert.Null(
            Roots(
                "# first\n" + first + "\n# second\n" + second,
                out X509Certificate2[] roots
            )
        );
        Assert.Equal(
            ["CN=first", "CN=second"],
            roots.Select(root => root.Subject)
        );
        Assert.NotNull(Roots("# nothing\n", out _));
        Assert.NotNull(Roots(first + "\n" + second[..80], out _));
        Assert.NotNull(Roots(Certificate("leaf", authority: false), out _));
        Assert.NotNull(
            Roots(first + "\n" + SignedCallTestKeys.PrivatePem, out _)
        );
        Assert.NotNull(
            Roots(PemEncoding.WriteString("CERTIFICATE", [1, 2, 3]), out _)
        );
    }

    private static string Certificate(string name, bool authority) =>
        SignedCallTestCertificates.Pem(name, authority);

    private static byte[] Der(string pem)
    {
        PemFields fields = PemEncoding.Find(pem);
        return Convert.FromBase64String(pem[fields.Base64Data]);
    }

    private static SignedCallFileFault? Private(
        string text,
        out SignedCallSigningKey? key
    ) =>
        SignedCallPem.ReadPrivateKey(
            Encoding.UTF8.GetBytes(text),
            "edge",
            out key
        );

    private static SignedCallFileFault? Public(
        string text,
        out SignedCallPublicKey[] keys
    ) =>
        SignedCallPem.ReadPublicKeys(
            Encoding.UTF8.GetBytes(text),
            "edge",
            _ => false,
            out keys
        );

    private static SignedCallFileFault? Roots(
        string text,
        out X509Certificate2[] roots
    ) => SignedCallPem.ReadRoots(Encoding.UTF8.GetBytes(text), out roots);
}
