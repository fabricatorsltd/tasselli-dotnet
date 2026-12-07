using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Integrations.Tests;

/// <summary>
/// One TLS certificate for every issuer host in the process. On macOS each
/// certificate with a private key opens a temporary keychain, so one per test
/// keeps securityd busy.
/// </summary>
internal static class OidcTestCertificate
{
    public static X509Certificate2 Shared { get; } = Create();

    private static X509Certificate2 Create()
    {
        X509Certificate2 certificate = SelfSigned();
        // Disposing deletes the temporary keychain.
        AppDomain.CurrentDomain.ProcessExit += (_, _) => certificate.Dispose();
        return certificate;
    }

    private static X509Certificate2 SelfSigned()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        if (!OperatingSystem.IsWindows())
        {
            return certificate;
        }
        // Schannel requires a persisted key handle, as in Kestrel's PEM loader.
        try
        {
            return X509CertificateLoader.LoadPkcs12(
                certificate.Export(X509ContentType.Pkcs12),
                null,
                X509KeyStorageFlags.DefaultKeySet
            );
        }
        finally
        {
            certificate.Dispose();
        }
    }
}
