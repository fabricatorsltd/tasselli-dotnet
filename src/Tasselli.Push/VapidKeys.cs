using System.Buffers.Text;
using System.Security.Cryptography;

namespace Tasselli.Push;

/// <summary>A VAPID key pair, in the form that web push tools share.</summary>
/// <param name="PublicKey">For the browser, as applicationServerKey: 65 bytes in base64url.</param>
/// <param name="PrivateKey">A secret, for WebPushOptions.PrivateKey: 32 bytes in base64url.</param>
public sealed record VapidKeyPair(string PublicKey, string PrivateKey)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[VAPID key pair]";
}

/// <summary>Makes and reads the keys of the web.</summary>
public static class VapidKeys
{
    /// <summary>Makes a new pair. Store it once: a browser subscribed with another key has to subscribe again.</summary>
    /// <returns>The pair.</returns>
    public static VapidKeyPair Generate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECParameters parameters = key.ExportParameters(true);
        var pair = new VapidKeyPair(
            Base64Url.EncodeToString(PushKeys.Point(parameters)),
            Base64Url.EncodeToString(parameters.D)
        );
        CryptographicOperations.ZeroMemory(parameters.D);
        return pair;
    }

    /// <summary>The public key that the browser needs to subscribe.</summary>
    /// <param name="privateKey">The private key of the app.</param>
    /// <returns>65 bytes in base64url.</returns>
    public static string PublicKeyOf(string privateKey)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        using ECDsa key = PushKeys.Vapid(privateKey)
            ?? throw new ArgumentException(
                "A VAPID private key is 32 bytes in base64url.",
                nameof(privateKey)
            );
        return Base64Url.EncodeToString(
            PushKeys.Point(key.ExportParameters(false))
        );
    }
}
