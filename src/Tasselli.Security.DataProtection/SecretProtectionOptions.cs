using System.Collections.Immutable;
using System.Security.Cryptography.X509Certificates;

namespace Tasselli.Security.DataProtection;

/// <summary>Trusted host configuration; certificates remain owned by the host.</summary>
public sealed class SecretProtectionOptions
{
    /// <summary>Stable discriminator shared only by cooperating host replicas.</summary>
    public string ApplicationName { get; set; } = "";

    /// <summary>Private RSA certificate used to wrap newly persisted master keys.</summary>
    public X509Certificate2? KeyEncryptionCertificate { get; set; }

    /// <summary>Retained private certificates needed to recover historical keys.</summary>
    public ImmutableArray<X509Certificate2> DecryptionCertificates { get; set; } =
    [];

    /// <summary>Explicit local-development exception; ignored outside Development.</summary>
    public bool AllowUnencryptedKeysInDevelopment { get; set; }

    /// <summary>
    /// Raw purposes that ILegacySecretReader may unprotect, such as data a host
    /// protected before it used Tasselli. Empty registers no reader. At most 16
    /// purposes; none may start with "foundation." or "tasselli.".
    /// </summary>
    public ImmutableArray<string> LegacyReadPurposes { get; set; } = [];

    public override string ToString() => "[secret protection options]";
}
