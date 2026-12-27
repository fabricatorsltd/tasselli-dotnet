using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Integrations.Tests;

internal static class SignedCallTestCertificates
{
    // A self-issued certificate, of an authority or of a server.
    public static string Pem(string name, bool authority)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest(
            "CN=" + name,
            key,
            HashAlgorithmName.SHA256
        );
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(authority, false, 0, true)
        );
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(1)
        );
        return certificate.ExportCertificatePem() + "\n";
    }
}
