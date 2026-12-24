using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Secrets;
using Tasselli.Security.DataProtection;
using Tasselli.Security.DataProtection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class SecretProtectionTests
{
    [Fact]
    [Trait("Platform", "true")]
    public Task SqlitePersistsEncryptedKeysAndSecretsAcrossHostRestarts() =>
        RestartAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPersistsEncryptedKeysAndSecretsAcrossHostRestarts() =>
        RestartAsync(true);

    [Fact]
    [Trait("Platform", "true")]
    public Task SqliteCertificateRotationKeepsExistingSecretsReadable() =>
        RotateAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresCertificateRotationKeepsExistingSecretsReadable() =>
        RotateAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresReplicasCanReadEachOthersNewKeys()
    {
        await using var database = new KeyRingDatabase(true);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        using ServiceProvider first = database.Provider(certificate);
        using ServiceProvider second = database.Provider(certificate);
        ISecretProtector one = first.GetRequiredService<ISecretProtector>();
        ISecretProtector two = second.GetRequiredService<ISecretProtector>();
        Task<string> left = Task.Run(() => one.Protect(Scope(), "first"));
        Task<string> right = Task.Run(() => two.Protect(Scope(), "second"));
        await Task.WhenAll(left, right);
        Assert.Equal("first", two.Unprotect(Scope(), await left));
        Assert.Equal("second", one.Unprotect(Scope(), await right));
    }

    [Fact]
    public async Task PurposesApplicationNamesTamperingAndMissingKeysFailClosed()
    {
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        string ciphertext;
        using (ServiceProvider first = database.Provider(certificate))
        {
            ISecretProtector protector =
                first.GetRequiredService<ISecretProtector>();
            ciphertext = protector.Protect(Scope(), "private-secret-canary");
            foreach (
                SecretProtectionScope wrong in new[]
                {
                    new SecretProtectionScope(
                        "another-authority",
                        Scope().Purposes
                    ),
                    new SecretProtectionScope(
                        "cloud",
                        ["tenant-b", "mailbox-a", "smtp-password.v1"]
                    ),
                    new SecretProtectionScope(
                        "cloud",
                        ["tenant-a", "mailbox-b", "smtp-password.v1"]
                    ),
                    new SecretProtectionScope(
                        "cloud",
                        ["tenant-a", "mailbox-a", "oauth-token.v1"]
                    ),
                    new SecretProtectionScope(
                        "cloud",
                        ["tenant-a/mailbox-a", "smtp-password.v1"]
                    ),
                }
            )
            {
                Assert.ThrowsAny<CryptographicException>(() =>
                    protector.Unprotect(wrong, ciphertext)
                );
            }
            char[] altered = ciphertext.ToCharArray();
            altered[altered.Length / 2] =
                altered[altered.Length / 2] == 'A' ? 'B' : 'A';
            Assert.ThrowsAny<CryptographicException>(() =>
                protector.Unprotect(Scope(), new string(altered))
            );
            Assert.ThrowsAny<CryptographicException>(() =>
                protector.Unprotect(Scope(), "plaintext-is-not-a-fallback")
            );
        }
        using (
            ServiceProvider other = database.Provider(
                certificate,
                application: "different-product"
            )
        )
        {
            Assert.ThrowsAny<CryptographicException>(() =>
                other
                    .GetRequiredService<ISecretProtector>()
                    .Unprotect(Scope(), ciphertext)
            );
        }
        await using (KeyRingContext context = database.Context())
        {
            await context.DataProtectionKeys.ExecuteDeleteAsync();
        }
        using ServiceProvider restarted = database.Provider(certificate);
        Assert.ThrowsAny<CryptographicException>(() =>
            restarted
                .GetRequiredService<ISecretProtector>()
                .Unprotect(Scope(), ciphertext)
        );
    }

    [Fact]
    public async Task SecretsPreserveUnicodeWhitespaceAndBoundsWithoutPurposeCollisions()
    {
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        using ServiceProvider provider = database.Provider(certificate);
        ISecretProtector protector =
            provider.GetRequiredService<ISecretProtector>();
        foreach (
            string secret in new[]
            {
                "",
                " \r\n password ü 🔑 \t",
                new string('界', 262144),
            }
        )
        {
            Assert.Equal(
                secret,
                protector.Unprotect(Scope(), protector.Protect(Scope(), secret))
            );
        }
        Assert.Throws<ArgumentException>(() =>
            protector.Protect(Scope(), new string('x', 262145))
        );
        Assert.Throws<ArgumentException>(() =>
            protector.Protect(Scope(), "\ud800")
        );
        Assert.Throws<ArgumentException>(() =>
            protector.Protect(new("cloud", ["\ud800"]), "secret")
        );
        Assert.Throws<ArgumentException>(() =>
            protector.Protect(new("cloud", []), "secret")
        );
    }

    [Fact]
    public async Task BinarySecretsRoundTripWithinTheCallerBound()
    {
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        using ServiceProvider provider = database.Provider(certificate);
        IBinarySecretProtector protector =
            provider.GetRequiredService<IBinarySecretProtector>();
        byte[] payload = RandomNumberGenerator.GetBytes(64 * 1024);
        byte[] ciphertext = protector.Protect(Scope(), payload, payload.Length);
        Assert.Equal(
            payload,
            protector.Unprotect(Scope(), ciphertext, payload.Length)
        );
        Assert.Throws<ArgumentException>(() =>
            protector.Unprotect(Scope(), ciphertext, 1024)
        );
        Assert.Throws<ArgumentException>(() =>
            protector.Protect(Scope(), payload, payload.Length - 1)
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            protector.Protect(
                Scope(),
                payload,
                IBinarySecretProtector.MaximumPlaintextBytes + 1
            )
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(
                new("cloud", ["tenant-b"]),
                ciphertext,
                payload.Length
            )
        );
    }

    [Fact]
    public async Task LegacyReaderUnprotectsOnlyAllowlistedRawPurposes()
    {
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        using ServiceProvider without = database.Provider(certificate);
        Assert.Null(without.GetService<ILegacySecretReader>());
        using ServiceProvider provider = database
            .Services(certificate, configure: options =>
                options.LegacyReadPurposes = ["Contoso.Mail.Rendered.v1"]
            )
            .BuildServiceProvider();
        string legacy = provider
            .GetRequiredService<IDataProtectionProvider>()
            .CreateProtector("Contoso.Mail.Rendered.v1")
            .Protect("{\"subject\":\"Ciao\"}");
        ILegacySecretReader reader =
            provider.GetRequiredService<ILegacySecretReader>();
        Assert.Equal(
            "{\"subject\":\"Ciao\"}",
            reader.Unprotect("Contoso.Mail.Rendered.v1", legacy, 1000)
        );
        Assert.Throws<ArgumentException>(() =>
            reader.Unprotect("Contoso.Mail.Model.v1", legacy, 1000)
        );
        Assert.Throws<ArgumentException>(() =>
            reader.Unprotect("Contoso.Mail.Rendered.v1", legacy, 4)
        );
        string foundation = provider
            .GetRequiredService<ISecretProtector>()
            .Protect(Scope(), "private-secret-canary");
        foreach (
            string purpose in new[]
            {
                "foundation.secrets.v1",
                "Foundation.secrets.v1",
                "tasselli.secrets.v1",
                "Tasselli.Mail.v1",
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                database
                    .Services(certificate, configure: options =>
                        options.LegacyReadPurposes = [purpose]
                    )
                    .BuildServiceProvider()
            );
        }
        Assert.Throws<ArgumentException>(() =>
            reader.Unprotect("foundation.secrets.v1", foundation, 1000)
        );
    }

    [Theory]
    [InlineData("Production", false)]
    [InlineData("Production", true)]
    [InlineData("Staging", true)]
    [InlineData("Development", false)]
    public void CertificateIsRequiredByDefaultAndOutsideDevelopment(
        string environment,
        bool allow
    )
    {
        var services = new ServiceCollection();
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliDataProtection(
                new EnvironmentInfo(environment),
                options =>
                {
                    options.ApplicationName = "product";
                    options.AllowUnencryptedKeysInDevelopment = allow;
                }
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public async Task DevelopmentPlaintextKeyOptInStillRequiresExplicitStorageAndAppNameIsStable()
    {
        var services = new ServiceCollection();
        services.AddTasselliDataProtection(
            new EnvironmentInfo("Development"),
            options =>
            {
                options.ApplicationName = "product";
                options.AllowUnencryptedKeysInDevelopment = true;
            }
        );
        using (ServiceProvider missingStorage = services.BuildServiceProvider())
        {
            Assert.Throws<OptionsValidationException>(() =>
                missingStorage
                    .GetRequiredService<ISecretProtector>()
                    .Protect(Scope(), "secret")
            );
        }
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        ServiceCollection overwritten = database.Services(certificate);
        overwritten.AddDataProtection().SetApplicationName("silent-override");
        using ServiceProvider conflicting = overwritten.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            conflicting
                .GetRequiredService<ISecretProtector>()
                .Protect(Scope(), "secret")
        );
    }

    [Fact]
    public void PublicOnlyCertificateIsRejectedBeforeRegistration()
    {
        using X509Certificate2 privateCertificate = Certificate();
        using X509Certificate2 publicOnly =
            X509CertificateLoader.LoadCertificate(
                privateCertificate.Export(X509ContentType.Cert)
            );
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliDataProtection(
                new EnvironmentInfo("Production"),
                options =>
                {
                    options.ApplicationName = "product";
                    options.KeyEncryptionCertificate = publicOnly;
                }
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public void PublicOnlyDecryptionCertificateIsRejectedBeforeRegistration()
    {
        using X509Certificate2 certificate = Certificate();
        using X509Certificate2 old = Certificate();
        using X509Certificate2 publicOnly =
            X509CertificateLoader.LoadCertificate(
                old.Export(X509ContentType.Cert)
            );
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliDataProtection(
                new EnvironmentInfo("Production"),
                options =>
                {
                    options.ApplicationName = "product";
                    options.KeyEncryptionCertificate = certificate;
                    options.DecryptionCertificates = [publicOnly];
                }
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public void CiphertextOutsideItsBoundIsRefusedBeforeUnprotecting()
    {
        var protector = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        foreach (string ciphertext in new[] { "", new string('A', 2097153) })
        {
            ArgumentException text = Assert.Throws<ArgumentException>(() =>
                protector.Unprotect(Scope(), ciphertext)
            );
            Assert.Equal(
                "Protected secret exceeds its size bound.",
                text.Message
            );
        }
        ArgumentException binary = Assert.Throws<ArgumentException>(() =>
            protector.Unprotect(Scope(), [], 1024)
        );
        Assert.Equal(
            "Protected secret exceeds its size bound.",
            binary.Message
        );
    }

    [Fact]
    public void BinaryUnprotectChecksTheCallerBound()
    {
        var protector = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        byte[] ciphertext = protector.Protect(Scope(), new byte[16], 16);
        foreach (
            int bound in new[]
            {
                0,
                IBinarySecretProtector.MaximumPlaintextBytes + 1,
            }
        )
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                protector.Unprotect(Scope(), ciphertext, bound)
            );
        }
        // Within the ciphertext allowance but over the plaintext bound.
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            protector.Unprotect(Scope(), ciphertext, 8)
        );
        Assert.Equal("Secret exceeds its size bound.", error.Message);
    }

    [Fact]
    public void LegacyReaderRefusesAnInvalidBoundOrEmptyCiphertext()
    {
        var provider = new EphemeralDataProtectionProvider();
        var reader = new DataProtectionLegacySecretReader(
            provider,
            ["Contoso.Mail.Rendered.v1"]
        );
        string legacy = provider
            .CreateProtector("Contoso.Mail.Rendered.v1")
            .Protect("legacy");
        foreach (
            int bound in new[]
            {
                0,
                DataProtectionLegacySecretReader.MaximumPlaintextCharacters + 1,
            }
        )
        {
            Assert.Throws<ArgumentOutOfRangeException>(() =>
                reader.Unprotect("Contoso.Mail.Rendered.v1", legacy, bound)
            );
        }
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            reader.Unprotect("Contoso.Mail.Rendered.v1", "", 1000)
        );
        Assert.Equal("Protected secret exceeds its size bound.", error.Message);
    }

    [Fact]
    public void LegacyReaderAcceptsEveryBoundUpToItsLimit()
    {
        var provider = new EphemeralDataProtectionProvider();
        var reader = new DataProtectionLegacySecretReader(
            provider,
            ["Contoso.Mail.Rendered.v1"]
        );
        IDataProtector legacy = provider.CreateProtector(
            "Contoso.Mail.Rendered.v1"
        );
        Assert.Equal(
            "x",
            reader.Unprotect("Contoso.Mail.Rendered.v1", legacy.Protect("x"), 1)
        );
        string sealedLegacy = legacy.Protect("legacy");
        Assert.Equal(
            "legacy",
            reader.Unprotect(
                "Contoso.Mail.Rendered.v1",
                sealedLegacy,
                DataProtectionLegacySecretReader.MaximumPlaintextCharacters
            )
        );
        Assert.Equal(
            "legacy",
            reader.Unprotect("Contoso.Mail.Rendered.v1", sealedLegacy, 6)
        );
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            reader.Unprotect("Contoso.Mail.Rendered.v1", sealedLegacy, 5)
        );
        Assert.Equal("Secret exceeds its size bound.", error.Message);
    }

    [Fact]
    public void LegacyReaderUnprotectsACiphertextAtItsSizeBound()
    {
        var reader = new DataProtectionLegacySecretReader(
            new EphemeralDataProtectionProvider(),
            ["Contoso.Mail.Rendered.v1"]
        );
        // The bound for one character: (3 * 1 + 256) * 4 / 3 + 4.
        Assert.ThrowsAny<CryptographicException>(() =>
            reader.Unprotect(
                "Contoso.Mail.Rendered.v1",
                new string('A', 349),
                1
            )
        );
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            reader.Unprotect(
                "Contoso.Mail.Rendered.v1",
                new string('A', 350),
                1
            )
        );
        Assert.Equal("Protected secret exceeds its size bound.", error.Message);
    }

    [Fact]
    public void LegacyReaderAllowsSixteenPurposesOfAtMost200Characters()
    {
        var provider = new EphemeralDataProtectionProvider();
        string[] sixteen = [.. Enumerable.Range(0, 16).Select(i => $"p{i}")];
        _ = new DataProtectionLegacySecretReader(provider, [.. sixteen]);
        _ = new DataProtectionLegacySecretReader(
            provider,
            [new string('p', 200)]
        );
        foreach (
            string[] purposes in new string[][]
            {
                [.. sixteen, "p16"],
                [new string('p', 201)],
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                new DataProtectionLegacySecretReader(provider, [.. purposes])
            );
        }
    }

    [Fact]
    public void CiphertextAtItsBoundReachesUnprotect()
    {
        var protector = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(Scope(), new string('A', 2097152))
        );
        Assert.ThrowsAny<CryptographicException>(() =>
            protector.Unprotect(Scope(), new byte[1024 + 256], 1024)
        );
        ArgumentException binary = Assert.Throws<ArgumentException>(() =>
            protector.Unprotect(Scope(), new byte[1024 + 257], 1024)
        );
        Assert.Equal(
            "Protected secret exceeds its size bound.",
            binary.Message
        );
    }

    [Fact]
    public void BinaryBoundsOfOneAndOfTheCapAreAccepted()
    {
        var protector = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        foreach (
            int bound in new[]
            {
                1,
                IBinarySecretProtector.MaximumPlaintextBytes,
            }
        )
        {
            byte[] ciphertext = protector.Protect(Scope(), [7], bound);
            Assert.Equal(
                new byte[] { 7 },
                protector.Unprotect(Scope(), ciphertext, bound)
            );
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BinaryProtectClearsItsCopyOfThePlaintext(bool failing)
    {
        var provider = new RecordingProtector { Fails = failing };
        var protector = new DataProtectionSecretProtector(provider);
        byte[] plaintext = [1, 2, 3, 4];

        if (failing)
        {
            Assert.Throws<CryptographicException>(() =>
                protector.Protect(Scope(), plaintext, 4)
            );
        }
        else
        {
            Assert.Equal([9], protector.Protect(Scope(), plaintext, 4));
        }

        Assert.Equal(plaintext, provider.ReceivedContent);
        Assert.Equal(new byte[4], provider.Received);
        // The caller's own buffer is the caller's to clear.
        Assert.Equal([1, 2, 3, 4], plaintext);
    }

    [Fact]
    public void BinaryUnprotectClearsAPlaintextOverTheBoundOnly()
    {
        byte[] plaintext = [1, 2, 3, 4];
        var protector = new DataProtectionSecretProtector(
            new RecordingProtector { Plaintext = plaintext }
        );

        Assert.Same(plaintext, protector.Unprotect(Scope(), [9], 4));
        Assert.Equal([1, 2, 3, 4], plaintext);

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            protector.Unprotect(Scope(), [9], 3)
        );
        Assert.Equal("Secret exceeds its size bound.", error.Message);
        Assert.Equal(new byte[4], plaintext);
    }

    [Fact]
    public void ScopesAllowSixteenPurposesAndSegmentsOfAtMost200Characters()
    {
        var protector = new DataProtectionSecretProtector(
            new EphemeralDataProtectionProvider()
        );
        string[] sixteen = [.. Enumerable.Range(0, 16).Select(i => $"p{i}")];
        foreach (
            SecretProtectionScope scope in new SecretProtectionScope[]
            {
                new("cloud", [.. sixteen]),
                new(new string('a', 200), ["tenant-a"]),
                new("cloud", [new string('p', 200)]),
            }
        )
        {
            Assert.Equal(
                "secret",
                protector.Unprotect(scope, protector.Protect(scope, "secret"))
            );
        }
        foreach (
            SecretProtectionScope scope in new SecretProtectionScope[]
            {
                new("cloud", [.. sixteen, "p16"]),
                new(new string('a', 201), ["tenant-a"]),
                new("cloud", [new string('p', 201)]),
            }
        )
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                protector.Protect(scope, "secret")
            );
            Assert.Equal("Invalid secret protection scope.", error.Message);
        }
    }

    [Fact]
    public void RegistrationAllowsA128CharacterNameAndSixteenDecryptionCertificates()
    {
        using X509Certificate2 certificate = Certificate();
        foreach (
            (string name, int certificates, bool valid) in new[]
            {
                (new string('n', 128), 16, true),
                (new string('n', 129), 0, false),
                ("product", 17, false),
            }
        )
        {
            var services = new ServiceCollection();
            void Register() =>
                services.AddTasselliDataProtection(
                    new EnvironmentInfo("Development"),
                    options =>
                    {
                        options.ApplicationName = name;
                        options.AllowUnencryptedKeysInDevelopment = true;
                        options.DecryptionCertificates =
                        [
                            .. Enumerable.Repeat(certificate, certificates),
                        ];
                    }
                );
            if (valid)
            {
                Register();
                continue;
            }
            ArgumentException error = Assert.Throws<ArgumentException>(
                Register
            );
            Assert.Equal(
                "Invalid secret protection configuration.",
                error.Message
            );
            Assert.Empty(services);
        }
    }

    [Fact]
    public void AKeyEncryptionCertificateUnder2048BitsIsRejected()
    {
        using X509Certificate2 weak = GraphApplicationTokenTests.Certificate(
            1024
        );
        var services = new ServiceCollection();
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            services.AddTasselliDataProtection(
                new EnvironmentInfo("Production"),
                options =>
                {
                    options.ApplicationName = "product";
                    options.KeyEncryptionCertificate = weak;
                }
            )
        );
        Assert.Equal(
            "A certificate with a private RSA key of at least 2048 bits is required.",
            error.Message
        );
        Assert.Empty(services);
    }

    [Fact]
    public async Task MissingKeyTableDoesNotCreateSchemaOrFallBackToAnotherRepository()
    {
        await using var database = new KeyRingDatabase(false);
        using X509Certificate2 certificate = Certificate();
        using ServiceProvider provider = database.Provider(certificate);
        Assert.ThrowsAny<CryptographicException>(() =>
            provider
                .GetRequiredService<ISecretProtector>()
                .Protect(Scope(), "secret")
        );
        await using KeyRingContext context = database.Context();
        await Assert.ThrowsAsync<Microsoft.Data.Sqlite.SqliteException>(() =>
            context.DataProtectionKeys.AnyAsync()
        );
    }

    [Fact]
    public async Task DevelopmentCanExplicitlyOptIntoAnUnencryptedPersistedKeyRing()
    {
        await using var database = new KeyRingDatabase(false);
        await database.CreateAsync();
        var services = new ServiceCollection();
        services.AddScoped(_ => database.Context());
        services.AddTasselliDataProtectionEf<KeyRingContext>(
            new EnvironmentInfo("Development"),
            options =>
            {
                options.ApplicationName = "development-fixture";
                options.AllowUnencryptedKeysInDevelopment = true;
            }
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        ISecretProtector protector =
            provider.GetRequiredService<ISecretProtector>();
        Assert.Equal(
            "secret",
            protector.Unprotect(Scope(), protector.Protect(Scope(), "secret"))
        );
    }

    internal static X509Certificate2 Certificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=tasselli-key-ring-fixture",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1
        );
        using X509Certificate2 certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30)
        );
        return X509CertificateLoader.LoadPkcs12(
            certificate.Export(X509ContentType.Pkcs12),
            null
        );
    }

    private static async Task RestartAsync(bool postgres)
    {
        await using var database = new KeyRingDatabase(postgres);
        await database.CreateAsync();
        using X509Certificate2 certificate = Certificate();
        const string secret = "smtp-runtime-password-canary";
        using (ServiceProvider first = database.Provider(certificate))
        {
            string protectedValue = first
                .GetRequiredService<ISecretProtector>()
                .Protect(Scope(), secret);
            await using KeyRingContext context = database.Context();
            context.Secrets.Add(
                new StoredSecret { ProtectedValue = protectedValue }
            );
            await context.SaveChangesAsync();
            string xml = (await context.DataProtectionKeys.SingleAsync()).Xml!;
            Assert.Contains("encryptedSecret", xml);
            Assert.DoesNotContain("<masterKey", xml);
            Assert.DoesNotContain(secret, xml);
            Assert.DoesNotContain(secret, protectedValue);
        }
        using ServiceProvider restarted = database.Provider(certificate);
        await using KeyRingContext read = database.Context();
        string stored = (await read.Secrets.SingleAsync()).ProtectedValue;
        Assert.Equal(
            secret,
            restarted
                .GetRequiredService<ISecretProtector>()
                .Unprotect(Scope(), stored)
        );
    }

    private static async Task RotateAsync(bool postgres)
    {
        await using var database = new KeyRingDatabase(postgres);
        await database.CreateAsync();
        using X509Certificate2 oldCertificate = Certificate();
        using X509Certificate2 newCertificate = Certificate();
        string oldValue;
        using (ServiceProvider original = database.Provider(oldCertificate))
        {
            oldValue = original
                .GetRequiredService<ISecretProtector>()
                .Protect(Scope(), "old-secret");
        }
        string newValue;
        using (
            ServiceProvider rotated = database.Provider(
                newCertificate,
                oldCertificate
            )
        )
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            rotated
                .GetRequiredService<IKeyManager>()
                .CreateNewKey(now, now.AddDays(90));
            newValue = rotated
                .GetRequiredService<ISecretProtector>()
                .Protect(Scope(), "new-secret");
        }
        using (
            ServiceProvider restarted = database.Provider(
                newCertificate,
                oldCertificate
            )
        )
        {
            ISecretProtector protector =
                restarted.GetRequiredService<ISecretProtector>();
            Assert.Equal("old-secret", protector.Unprotect(Scope(), oldValue));
            Assert.Equal("new-secret", protector.Unprotect(Scope(), newValue));
        }
        using ServiceProvider withoutOldKeyCertificate = database.Provider(
            newCertificate
        );
        ISecretProtector current =
            withoutOldKeyCertificate.GetRequiredService<ISecretProtector>();
        Assert.Equal("new-secret", current.Unprotect(Scope(), newValue));
        Assert.ThrowsAny<CryptographicException>(() =>
            current.Unprotect(Scope(), oldValue)
        );
    }

    private static SecretProtectionScope Scope() =>
        new("cloud", ["tenant-a", "mailbox-a", "smtp-password.v1"]);

    internal sealed class KeyRingContext(
        DbContextOptions<KeyRingContext> options
    ) : DbContext(options), IDataProtectionKeyContext
    {
        public DbSet<DataProtectionKey> DataProtectionKeys =>
            Set<DataProtectionKey>();
        public DbSet<StoredSecret> Secrets => Set<StoredSecret>();
    }

    internal sealed class StoredSecret
    {
        public int Id { get; set; }
        public string ProtectedValue { get; set; } = "";
    }

    internal sealed class KeyRingDatabase : IAsyncDisposable
    {
        private readonly DbContextOptions<KeyRingContext> _options;

        public KeyRingDatabase(bool postgres)
        {
            var options = new DbContextOptionsBuilder<KeyRingContext>();
            if (postgres)
            {
                TestServer.Use(options, "keys", pooling: false);
            }
            else
            {
                string path = System.IO.Path.Combine(
                    System.IO.Path.GetTempPath(),
                    "tasselli-keys-" + Guid.NewGuid().ToString("N") + ".db"
                );
                options.UseSqlite("Data Source=" + path + ";Pooling=False");
            }
            _options = options.Options;
        }

        public KeyRingContext Context() => new(_options);

        public async Task CreateAsync()
        {
            await using KeyRingContext context = Context();
            await context.Database.EnsureCreatedAsync();
        }

        public ServiceCollection Services(
            X509Certificate2 certificate,
            X509Certificate2? old = null,
            string application = "tasselli-secret-fixture",
            Action<SecretProtectionOptions>? configure = null
        )
        {
            var services = new ServiceCollection();
            services.AddDbContext<KeyRingContext>(options =>
            {
                using KeyRingContext source = Context();
                if (source.Database.IsNpgsql() || source.Database.IsSqlServer())
                {
                    TestServer.UseConnection(
                        options,
                        source.Database.GetConnectionString()!
                    );
                }
                else
                {
                    options.UseSqlite(source.Database.GetConnectionString());
                }
            });
            services.AddTasselliDataProtectionEf<KeyRingContext>(
                new EnvironmentInfo("Production"),
                options =>
                {
                    options.ApplicationName = application;
                    options.KeyEncryptionCertificate = certificate;
                    options.DecryptionCertificates = old is null ? [] : [old];
                    configure?.Invoke(options);
                }
            );
            return services;
        }

        public ServiceProvider Provider(
            X509Certificate2 certificate,
            X509Certificate2? old = null,
            string application = "tasselli-secret-fixture"
        ) => Services(certificate, old, application).BuildServiceProvider();

        public async ValueTask DisposeAsync()
        {
            await using KeyRingContext context = Context();
            await context.Database.EnsureDeletedAsync();
        }
    }

    // Keeps the array it was given, and what it held at that moment.
    private sealed class RecordingProtector : IDataProtector
    {
        public bool Fails { get; init; }

        public byte[] Plaintext { get; init; } = [];

        public byte[]? Received { get; private set; }

        public byte[]? ReceivedContent { get; private set; }

        public IDataProtector CreateProtector(string purpose) => this;

        public byte[] Protect(byte[] plaintext)
        {
            Received = plaintext;
            ReceivedContent = [.. plaintext];
            return Fails ? throw new CryptographicException() : [9];
        }

        public byte[] Unprotect(byte[] protectedData) => Plaintext;
    }

    private sealed class EnvironmentInfo(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;
        public string ApplicationName { get; set; } = "tasselli-tests";
        public string ContentRootPath { get; set; } = "";
        public IFileProvider ContentRootFileProvider { get; set; } =
            new NullFileProvider();
    }
}
