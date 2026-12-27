using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Security.DataProtection;

public static class SecretProtectionRegistration
{
    /// <summary>Configure storage explicitly on the returned builder, or use the EF adapter.</summary>
    public static IDataProtectionBuilder AddTasselliDataProtection(
        this IServiceCollection services,
        IHostEnvironment environment,
        Action<SecretProtectionOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new SecretProtectionOptions();
        configure(options);
        if (
            string.IsNullOrWhiteSpace(options.ApplicationName)
            || options.ApplicationName.Length > 128
            || options.ApplicationName.Any(char.IsControl)
            || options.DecryptionCertificates.IsDefault
            || options.DecryptionCertificates.Length > 16
            || !DataProtectionLegacySecretReader.IsValid(
                options.LegacyReadPurposes
            )
        )
        {
            throw new ArgumentException(
                "Invalid secret protection configuration."
            );
        }
        if (
            options.KeyEncryptionCertificate is null
            && !(
                environment.IsDevelopment()
                && options.AllowUnencryptedKeysInDevelopment
            )
        )
        {
            throw new InvalidOperationException(
                "A key-encryption certificate is required."
            );
        }
        foreach (X509Certificate2 certificate in options.DecryptionCertificates)
        {
            RequirePrivateRsaKey(certificate);
        }
        if (options.KeyEncryptionCertificate is not null)
        {
            RequirePrivateRsaKey(options.KeyEncryptionCertificate);
        }
        string applicationName = options.ApplicationName;
        bool encrypted = options.KeyEncryptionCertificate is not null;
        IDataProtectionBuilder builder = services
            .AddDataProtection()
            .SetApplicationName(applicationName);
        if (options.KeyEncryptionCertificate is not null)
        {
            builder.ProtectKeysWithCertificate(
                options.KeyEncryptionCertificate
            );
        }
        if (!options.DecryptionCertificates.IsEmpty)
        {
            builder.UnprotectKeysWithAnyCertificate([
                .. options.DecryptionCertificates,
            ]);
        }
        services
            .AddOptions<DataProtectionOptions>()
            .Validate(
                value => value.ApplicationDiscriminator == applicationName,
                "Conflicting Data Protection application name."
            )
            .ValidateOnStart();
        services
            .AddOptions<KeyManagementOptions>()
            .Validate(
                value => value.XmlRepository is not null,
                "Configure an explicit persistent Data Protection repository."
            )
            .Validate(
                value => !encrypted || value.XmlEncryptor is not null,
                "Data Protection key encryption must remain enabled."
            )
            .ValidateOnStart();
        if (encrypted)
        {
            services.AddKeyRingReader();
            services.TryAddEnumerable(
                ServiceDescriptor.Singleton<
                    IHostedService,
                    KeyRingStartWarning
                >()
            );
        }
        services.TryAddSingleton<
            ISecretProtector,
            DataProtectionSecretProtector
        >();
        services.TryAddSingleton<
            IBinarySecretProtector,
            DataProtectionSecretProtector
        >();
        if (!options.LegacyReadPurposes.IsEmpty)
        {
            ImmutableArray<string> purposes = options.LegacyReadPurposes;
            services.TryAddSingleton<ILegacySecretReader>(
                provider => new DataProtectionLegacySecretReader(
                    provider.GetRequiredService<IDataProtectionProvider>(),
                    purposes
                )
            );
        }
        return builder;
    }

    private static void RequirePrivateRsaKey(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using RSA? key = certificate.GetRSAPrivateKey();
        if (key is null || key.KeySize < 2048)
        {
            throw new ArgumentException(
                "A certificate with a private RSA key of at least 2048 bits is required."
            );
        }
    }
}
