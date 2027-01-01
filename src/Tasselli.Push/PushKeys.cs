using System.Buffers.Text;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;

namespace Tasselli.Push;

// The keys as the host hands them over. A reader answers null and never throws
// with the text, which could end in a log.
internal static class PushKeys
{
    private const int MaximumKeyText = 64 * 1024;
    private const int PointLength = 65;

    // The order of P-256. Not every system refuses a private key above it.
    private static readonly byte[] Order = Convert.FromHexString(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
    );

    public static ECDsa? Apple(string? pem)
    {
        var key = ECDsa.Create();
        try
        {
            if (pem is { Length: > 0 and <= MaximumKeyText })
            {
                key.ImportFromPem(pem);
                // By number: the name of the curve differs between systems. The
                // export fails for a public key.
                ECParameters parameters = key.ExportParameters(true);
                CryptographicOperations.ZeroMemory(parameters.D);
                if (
                    parameters.Curve.Oid.Value
                    == ECCurve.NamedCurves.nistP256.Oid.Value
                )
                {
                    return key;
                }
            }
        }
        catch (Exception error)
            when (error is ArgumentException or CryptographicException)
        {
            // Rejected below.
        }
        key.Dispose();
        return null;
    }

    [SuppressMessage(
        "Reliability",
        "CA2000",
        Justification = "The account key disposes the RSA key."
    )]
    public static GoogleAccountKey? Google(string? json)
    {
        if (json is not { Length: > 0 and <= MaximumKeyText })
        {
            return null;
        }
        try
        {
            using var document = JsonDocument.Parse(json);
            JsonElement root = document.RootElement;
            if (
                root.ValueKind != JsonValueKind.Object
                || Text(root, "type") != "service_account"
                || Text(root, "project_id") is not { } project
                || !IsProjectId(project)
                || Text(root, "client_email") is not { Length: > 0 } email
                || Text(root, "private_key") is not { } pem
                || Rsa(pem) is not { } key
            )
            {
                return null;
            }
            return new(project, email, Text(root, "private_key_id"), key);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    public static ECDsa? Vapid(string? text)
    {
        byte[]? secret = Decode(text, Order.Length);
        try
        {
            return
                secret is null
                || !secret.AsSpan().ContainsAnyExcept((byte)0)
                || secret.AsSpan().SequenceCompareTo(Order) >= 0
                ? null
                : ECDsa.Create(
                    new ECParameters
                    {
                        Curve = ECCurve.NamedCurves.nistP256,
                        D = secret,
                    }
                );
        }
        catch (Exception error) when (IsBadKey(error))
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    // The key of a browser subscription. Null when it is not a point of P-256.
    public static ECDiffieHellman? BrowserKey(byte[] point)
    {
        if (point.Length != PointLength || point[0] != 4)
        {
            return null;
        }
        try
        {
            return ECDiffieHellman.Create(
                new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP256,
                    Q = new() { X = point[1..33], Y = point[33..] },
                }
            );
        }
        catch (Exception error) when (IsBadKey(error))
        {
            return null;
        }
    }

    // The public key, uncompressed.
    public static byte[] Point(ECParameters key) =>
        [4, .. key.Q.X!, .. key.Q.Y!];

    // Base64url of exactly these many bytes.
    public static byte[]? Decode(string? text, int length)
    {
        try
        {
            return
                text is { Length: <= 128 }
                && Base64Url.IsValid(text, out int found)
                && found == length
                ? Base64Url.DecodeFromChars(text)
                : null;
        }
        catch (FormatException)
        {
            return null;
        }
    }

    // Also the words of the providers go through here.
    public static string? Text(JsonElement parent, string name)
    {
        try
        {
            return
                parent.ValueKind == JsonValueKind.Object
                && parent.TryGetProperty(name, out JsonElement value)
                && value.ValueKind == JsonValueKind.String
                ? value.GetString()
                : null;
        }
        catch (InvalidOperationException)
        {
            // Valid JSON whose text is not valid Unicode.
            return null;
        }
    }

    // Windows reports an invalid point as not supported.
    private static bool IsBadKey(Exception error) =>
        error
            is ArgumentException
                or CryptographicException
                or PlatformNotSupportedException;

    // It goes into the address of the send.
    private static bool IsProjectId(string value) =>
        value.Length is > 0 and <= 63
        && value.All(letter =>
            char.IsAsciiLetterLower(letter)
            || char.IsAsciiDigit(letter)
            || letter == '-'
        );

    private static RSA? Rsa(string pem)
    {
        var key = RSA.Create();
        try
        {
            key.ImportFromPem(pem);
            // The export fails for a public key.
            RSAParameters parameters = key.ExportParameters(true);
            foreach (
                byte[]? secret in new[]
                {
                    parameters.D,
                    parameters.P,
                    parameters.Q,
                    parameters.DP,
                    parameters.DQ,
                    parameters.InverseQ,
                }
            )
            {
                CryptographicOperations.ZeroMemory(secret);
            }
            if (key.KeySize >= 2048)
            {
                return key;
            }
        }
        catch (Exception error)
            when (error is ArgumentException or CryptographicException)
        {
            // Rejected below.
        }
        key.Dispose();
        return null;
    }
}

internal sealed record GoogleAccountKey(
    string ProjectId,
    string ClientEmail,
    string? KeyId,
    RSA Key
) : IDisposable
{
    public void Dispose() => Key.Dispose();

    public override string ToString() => "[Google account key]";
}
