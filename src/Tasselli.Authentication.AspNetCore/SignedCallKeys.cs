using System.Buffers.Text;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Tasselli.Authentication.AspNetCore;

// The private key of a caller. It is not disposed when another one takes its
// place, because a request may still sign with it.
internal sealed class SignedCallSigningKey
{
    private readonly ECDsa _key;
    private readonly byte[] _publicKey;

    // caller/thumbprint
    public string KeyId { get; }

    internal SignedCallSigningKey(string caller, ECDsa key, byte[] publicKey)
    {
        _key = key;
        _publicKey = publicKey;
        KeyId = caller + "/" + SignedCallThumbprint.Of(publicKey);
    }

    // 64 bytes: r, then s.
    public void Sign(ReadOnlySpan<byte> data, Span<byte> signature)
    {
        if (
            !_key.TrySignData(
                data,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation,
                out int written
            )
            || written != SignedCallFormat.SignatureBytes
        )
        {
            throw new CryptographicException("The call was not signed.");
        }
    }

    // The public half, as a receiver has it in its file.
    public string PublicKeyPem() =>
        PemEncoding.WriteString("PUBLIC KEY", _publicKey) + "\n";

    public override string ToString() => "[signed call key]";
}

// A public key of a caller. Like the private key it is never disposed.
internal sealed class SignedCallPublicKey
{
    private readonly ECDsa _key;

    // caller/thumbprint
    public string KeyId { get; }

    public string Thumbprint { get; }

    internal SignedCallPublicKey(string caller, ECDsa key, byte[] publicKey)
    {
        _key = key;
        Thumbprint = SignedCallThumbprint.Of(publicKey);
        KeyId = caller + "/" + Thumbprint;
    }

    public bool Verify(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        try
        {
            return _key.VerifyData(
                data,
                signature,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation
            );
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}

// The JWK thumbprint of RFC 7638 for a P-256 key.
internal static class SignedCallThumbprint
{
    // The 91 bytes of the public key end with X and Y.
    public static string Of(ReadOnlySpan<byte> publicKey) =>
        Base64Url.EncodeToString(
            SHA256.HashData(
                Encoding.ASCII.GetBytes(
                    "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\""
                        + Base64Url.EncodeToString(publicKey[^64..^32])
                        + "\",\"y\":\""
                        + Base64Url.EncodeToString(publicKey[^32..])
                        + "\"}"
                )
            )
        );
}

// Reads the PEM text of the three kinds of file. A fault names a line and
// never shows what stands there.
internal static class SignedCallPem
{
    public const int MaximumPublicKeys = 3;

    private const string NotP256 = "the key is not a valid P-256 key";

    public static SignedCallFileFault? ReadPrivateKey(
        ReadOnlySpan<byte> text,
        string caller,
        out SignedCallSigningKey? key
    )
    {
        key = null;
        int offset = 0;
        SignedCallFileFault? fault = Next(
            text,
            ref offset,
            comments: false,
            out Block block
        );
        if (fault is not null)
        {
            return fault;
        }
        bool pkcs8 = text[block.Label].SequenceEqual("PRIVATE KEY"u8);
        if (!pkcs8 && !text[block.Label].SequenceEqual("EC PRIVATE KEY"u8))
        {
            return new(
                "only a PRIVATE KEY or an EC PRIVATE KEY block is accepted",
                block.Line
            );
        }
        byte[] der = Decode(text, block);
        ECDsa? loaded = null;
        try
        {
            loaded = ECDsa.Create();
            int read;
            if (pkcs8)
            {
                loaded.ImportPkcs8PrivateKey(der, out read);
            }
            else
            {
                loaded.ImportECPrivateKey(der, out read);
            }
            byte[] publicKey = loaded.ExportSubjectPublicKeyInfo();
            if (read != der.Length || !IsP256(publicKey))
            {
                return new(NotP256, block.Line);
            }
            var candidate = new SignedCallSigningKey(caller, loaded, publicKey);
            if (!Matches(candidate, publicKey))
            {
                return new(NotP256, block.Line);
            }
            fault = End(text, offset, "the file has more than one key");
            if (fault is null)
            {
                key = candidate;
                loaded = null;
            }
            return fault;
        }
        catch (CryptographicException)
        {
            return new(NotP256, block.Line);
        }
        finally
        {
            loaded?.Dispose();
            CryptographicOperations.ZeroMemory(der);
        }
    }

    // One to three keys, or none at all for the single word none.
    public static SignedCallFileFault? ReadPublicKeys(
        ReadOnlySpan<byte> text,
        string caller,
        Func<string, bool> usedByAnother,
        out SignedCallPublicKey[] keys
    )
    {
        keys = [];
        if (
            text.SequenceEqual("none"u8)
            || text.SequenceEqual("none\n"u8)
            || text.SequenceEqual("none\r\n"u8)
        )
        {
            return null;
        }
        var found = new List<SignedCallPublicKey>(MaximumPublicKeys);
        int offset = 0;
        do
        {
            SignedCallFileFault? fault = Next(
                text,
                ref offset,
                comments: false,
                out Block block
            );
            if (fault is not null)
            {
                return fault;
            }
            if (!text[block.Label].SequenceEqual("PUBLIC KEY"u8))
            {
                return new("only PUBLIC KEY blocks are accepted", block.Line);
            }
            if (found.Count == MaximumPublicKeys)
            {
                return new("the file has more than three keys", block.Line);
            }
            if (ImportPublicKey(caller, Decode(text, block)) is not { } key)
            {
                return new(NotP256, block.Line);
            }
            if (found.Exists(other => other.Thumbprint == key.Thumbprint))
            {
                return new("the file has this key twice", block.Line);
            }
            if (usedByAnother(key.Thumbprint))
            {
                return new("another caller has this key", block.Line);
            }
            found.Add(key);
        } while (!IsBlank(text[offset..]));
        keys = [.. found];
        return null;
    }

    // Text between the certificates is accepted, as such files often have it.
    public static SignedCallFileFault? ReadRoots(
        ReadOnlySpan<byte> text,
        out X509Certificate2[] roots
    )
    {
        roots = [];
        var found = new List<X509Certificate2>();
        int offset = 0;
        while (true)
        {
            SignedCallFileFault? fault = Next(
                text,
                ref offset,
                comments: true,
                out Block block
            );
            if (fault is not null)
            {
                return fault;
            }
            if (block.Line == 0)
            {
                break;
            }
            if (!text[block.Label].SequenceEqual("CERTIFICATE"u8))
            {
                return new("only CERTIFICATE blocks are accepted", block.Line);
            }
            X509Certificate2 certificate;
            try
            {
                certificate = X509CertificateLoader.LoadCertificate(
                    Decode(text, block)
                );
            }
            catch (CryptographicException)
            {
                return new("the certificate cannot be read", block.Line);
            }
            if (!IsRoot(certificate))
            {
                return new(
                    "the certificate is not one of a root authority",
                    block.Line
                );
            }
            found.Add(certificate);
        }
        if (found.Count == 0)
        {
            return new("the file has no certificate");
        }
        roots = [.. found];
        return null;
    }

    internal static SignedCallPublicKey? ImportPublicKey(
        string caller,
        byte[] der
    )
    {
        if (!IsP256(der))
        {
            return null;
        }
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(der, out _);
            return new(caller, key, der);
        }
        catch (CryptographicException)
        {
            key.Dispose();
            return null;
        }
    }

    // The same form that a device key has: a named curve, an uncompressed
    // point and that point on the curve, on every system alike.
    private static bool IsP256(byte[] publicKey) =>
        DeviceKeyEncoding.TryParsePublicKey(
            Base64Url.EncodeToString(publicKey),
            out _
        );

    // The file states both halves, and a wrong public one would give a wrong
    // key id.
    private static bool Matches(SignedCallSigningKey key, byte[] publicKey)
    {
        Span<byte> signature = stackalloc byte[SignedCallFormat.SignatureBytes];
        key.Sign("tasselli"u8, signature);
        using var half = ECDsa.Create();
        half.ImportSubjectPublicKeyInfo(publicKey, out _);
        return half.VerifyData(
            "tasselli"u8,
            signature,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation
        );
    }

    // As for ExclusiveTrustedRoots: in a store of its own an intermediate
    // certificate anchors nothing.
    private static bool IsRoot(X509Certificate2 certificate) =>
        certificate
            .SubjectName.RawData.AsSpan()
            .SequenceEqual(certificate.IssuerName.RawData)
        && certificate
            .Extensions.OfType<X509BasicConstraintsExtension>()
            .Any(constraints => constraints.CertificateAuthority)
        && certificate
            .Extensions.OfType<X509KeyUsageExtension>()
            .All(usage =>
                usage.KeyUsages.HasFlag(X509KeyUsageFlags.KeyCertSign)
            );

    // The next block, with Line 0 at the end when comments are accepted. The
    // finder skips what it cannot read, so the text before a block counts too.
    private static SignedCallFileFault? Next(
        ReadOnlySpan<byte> text,
        ref int offset,
        bool comments,
        out Block block
    )
    {
        block = default;
        ReadOnlySpan<byte> rest = text[offset..];
        bool found = PemEncoding.TryFindUtf8(rest, out PemFields fields);
        ReadOnlySpan<byte> before = found
            ? rest[..fields.Location.GetOffsetAndLength(rest.Length).Offset]
            : rest;
        int broken = comments
            ? before.IndexOf("-----BEGIN"u8)
            : before.IndexOfAnyExcept(" \t\r\n"u8);
        if (broken >= 0)
        {
            return new(
                "a PEM block is damaged, or there is other text",
                LineOf(text, offset + broken)
            );
        }
        if (!found)
        {
            return comments ? null : new("the file is empty");
        }
        int start = offset;
        (int at, int length) = fields.Location.GetOffsetAndLength(rest.Length);
        offset = start + at + length;
        block = new(
            Shift(fields.Label, rest.Length, start),
            Shift(fields.Base64Data, rest.Length, start),
            fields.DecodedDataLength,
            LineOf(text, start + at)
        );
        return null;
    }

    private static SignedCallFileFault? End(
        ReadOnlySpan<byte> text,
        int offset,
        string reason
    )
    {
        int more = text[offset..].IndexOfAnyExcept(" \t\r\n"u8);
        return more < 0 ? null : new(reason, LineOf(text, offset + more));
    }

    private static bool IsBlank(ReadOnlySpan<byte> text) =>
        !text.ContainsAnyExcept(" \t\r\n"u8);

    private static byte[] Decode(ReadOnlySpan<byte> text, in Block block)
    {
        byte[] data = new byte[block.DecodedLength];
        Base64.DecodeFromUtf8(text[block.Data], data, out _, out _);
        return data;
    }

    private static Range Shift(Range range, int length, int by)
    {
        (int offset, int count) = range.GetOffsetAndLength(length);
        return new(offset + by, offset + by + count);
    }

    private static int LineOf(ReadOnlySpan<byte> text, int offset) =>
        text[..offset].Count((byte)'\n') + 1;

    private readonly record struct Block(
        Range Label,
        Range Data,
        int DecodedLength,
        int Line
    );
}
