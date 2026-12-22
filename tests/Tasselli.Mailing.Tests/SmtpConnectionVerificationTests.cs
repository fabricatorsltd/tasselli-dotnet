using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class SmtpConnectionVerificationTests
{
    [Fact]
    public async Task EncryptedSettingsChangeBetweenProbeAndSendWithoutRestart()
    {
        await using var database = new SecretProtectionTests.KeyRingDatabase(
            false
        );
        await database.CreateAsync();
        using X509Certificate2 certificate =
            SecretProtectionTests.Certificate();
        MailAuthority authority = Authority(MailAuthentication.Password);
        ServiceCollection services = database.Services(certificate);
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<ISmtpConnectionSettingsSource>(
            provider => new DatabaseSettings(
                database,
                provider.GetRequiredService<ISecretProtector>()
            )
        );
        services.AddTasselliConnectedSmtp();
        await using ServiceProvider provider = services.BuildServiceProvider();
        ISecretProtector protector =
            provider.GetRequiredService<ISecretProtector>();
        IConnectedMailConnectionVerifier verifier =
            provider.GetRequiredService<IConnectedMailConnectionVerifier>();
        IConnectedMailTransport sender =
            provider.GetRequiredService<IConnectedMailTransport>();

        await using var first = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: Plain("first", "first-password")
        );
        await SaveAsync(
            database,
            protector,
            Options(first.Port, "first", "first-password")
        );
        MailConnectionVerification original = await verifier.VerifyAsync(
            authority.Connection.Id,
            null
        );
        Assert.Equal(1, original.ConnectionRevision);
        Assert.Equal(MailVerificationScope.Credentials, original.Scope);
        AssertNoMail(first);

        await using var second = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: Plain("second", "second-password")
        );
        await SaveAsync(
            database,
            protector,
            Options(second.Port, "second", "second-password")
        );
        authority.Connection = authority.Connection with { Revision = 2 };
        MailConnectionVerification changed = await verifier.VerifyAsync(
            authority.Connection.Id,
            null
        );
        Assert.Equal(2, changed.ConnectionRevision);
        AssertNoMail(second);

        await using var third = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: Plain("third", "third-password")
        );
        await SaveAsync(
            database,
            protector,
            Options(third.Port, "third", "third-password")
        );
        authority.Connection = authority.Connection with { Revision = 3 };
        MailSubmission sent = await sender.SubmitAsync(
            authority.Connection.Id,
            null,
            new(
                "dynamic@example.test",
                "sender@example.test",
                ["recipient@example.test"],
                "Real submission",
                "Body"
            )
        );
        Assert.Equal("dynamic@example.test", sent.MessageId);
        Assert.Contains(
            "Body",
            await third.Body.Task.WaitAsync(TimeSpan.FromSeconds(5))
        );
        Assert.Equal(
            3,
            (
                (DatabaseSettings)
                    provider.GetRequiredService<ISmtpConnectionSettingsSource>()
            ).Reads
        );
    }

    [Theory]
    [InlineData(MailAuthentication.Anonymous)]
    [InlineData(MailAuthentication.DelegatedOAuth)]
    [InlineData(MailAuthentication.ApplicationOAuth)]
    public async Task ProbeUsesCurrentAuthModeWithoutMailSubmission(
        MailAuthentication mode
    )
    {
        await using var server = new MailTests.SmtpFixture(false);
        MailAuthority authority = Authority(mode);
        authority.Smtp = new(
            Options(server.Port),
            mode == MailAuthentication.Anonymous ? null : "sender@example.test"
        );
        using ServiceProvider provider = Provider(authority);
        MailConnectionVerification result = await provider
            .GetRequiredService<IConnectedMailConnectionVerifier>()
            .VerifyAsync(authority.Connection.Id, null);
        Assert.Equal(
            mode == MailAuthentication.Anonymous
                ? MailVerificationScope.Unspecified
                : MailVerificationScope.Credentials,
            result.Scope
        );
        Assert.Equal(authority.Connection.Revision, result.ConnectionRevision);
        Assert.Equal(MailProvider.Smtp, result.Provider);
        AssertNoMail(server);
        Assert.Equal(
            mode != MailAuthentication.Anonymous,
            server.Authentication.Task.IsCompletedSuccessfully
        );
        if (mode != MailAuthentication.Anonymous)
        {
            Assert.Equal(MailTokenAudience.Smtp, authority.RequestedAudience);
        }
    }

    [Fact]
    public async Task FailedAuthenticationIsRedactedAndNeverSubmits()
    {
        await using var server = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: "not-the-client-proof"
        );
        MailAuthority authority = Authority(MailAuthentication.Password);
        authority.Smtp = new(
            Options(server.Port, "fixture", "password-canary")
        );
        using ServiceProvider provider = Provider(authority);
        MailConnectionVerificationException error =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                provider
                    .GetRequiredService<IConnectedMailConnectionVerifier>()
                    .VerifyAsync(authority.Connection.Id, null)
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.DoesNotContain(
            "sensitive-auth-failure-canary",
            error.ToString()
        );
        Assert.DoesNotContain("password-canary", error.ToString());
        AssertNoMail(server);
    }

    [Fact]
    public async Task SendPermissionDoesNotGrantConnectionVerificationAndCancellationStopsResolution()
    {
        MailAuthority authority = Authority(MailAuthentication.Anonymous);
        authority.Connection = authority.Connection with
        {
            Capabilities = MailCapability.Send,
        };
        using ServiceProvider provider = Provider(authority);
        IConnectedMailConnectionVerifier verifier =
            provider.GetRequiredService<IConnectedMailConnectionVerifier>();
        MailConnectionVerificationException denied =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                verifier.VerifyAsync(authority.Connection.Id, null)
            );
        Assert.Equal(MailFailure.Unavailable, denied.Failure);
        Assert.Equal(0, authority.Rechecks);
        using var stop = new CancellationTokenSource();
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            verifier.VerifyAsync(authority.Connection.Id, null, stop.Token)
        );
        Assert.Equal(0, authority.Rechecks);
    }

    [Fact]
    public async Task RevocationDuringTokenAcquisitionPreventsConnection()
    {
        await using var server = new MailTests.SmtpFixture(false);
        MailAuthority authority = Authority(MailAuthentication.DelegatedOAuth);
        authority.Smtp = new(Options(server.Port), "sender@example.test");
        authority.OnToken = () => authority.Active = false;
        using ServiceProvider provider = Provider(authority);
        MailConnectionVerificationException denied =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                provider
                    .GetRequiredService<IConnectedMailConnectionVerifier>()
                    .VerifyAsync(authority.Connection.Id, null)
            );
        Assert.Equal(MailFailure.Unavailable, denied.Failure);
        Assert.Empty(server.Commands);
        Assert.False(server.Authentication.Task.IsCompleted);
    }

    [Theory]
    [InlineData(SmtpSecurity.Tls, SmtpCertificateValidation.Strict, false)]
    [InlineData(SmtpSecurity.StartTls, SmtpCertificateValidation.Strict, false)]
    [InlineData(
        SmtpSecurity.Tls,
        SmtpCertificateValidation.InsecureAcceptAny,
        true
    )]
    [InlineData(
        SmtpSecurity.StartTls,
        SmtpCertificateValidation.InsecureAcceptAny,
        true
    )]
    public async Task ProbeAppliesTheSelectedTlsPolicy(
        SmtpSecurity security,
        SmtpCertificateValidation validation,
        bool accepted
    )
    {
        await using var server = new SmtpTlsTests.TlsFixture(security);
        MailAuthority authority = Authority(MailAuthentication.Anonymous);
        SmtpOptions options = Options(server.Port);
        options.Security = security;
        options.CertificateValidation = validation;
        authority.Smtp = new(options);
        using ServiceProvider provider = Provider(authority);
        IConnectedMailConnectionVerifier verifier =
            provider.GetRequiredService<IConnectedMailConnectionVerifier>();
        if (accepted)
        {
            await verifier.VerifyAsync(authority.Connection.Id, null);
            Assert.True(server.Encrypted);
        }
        else
        {
            MailConnectionVerificationException error =
                await Assert.ThrowsAsync<MailConnectionVerificationException>(
                    () =>
                        verifier.VerifyAsync(authority.Connection.Id, null)
                );
            Assert.Equal(MailFailure.Unavailable, error.Failure);
            Assert.Equal(MailTransportCause.Tls, error.Diagnostics!.Cause);
        }
        Assert.False(server.Body.Task.IsCompleted);
    }

    [Fact]
    public async Task DirectTransportAlsoExposesAProbeWithoutSubmitting()
    {
        await using var server = new MailTests.SmtpFixture(false);
        var transport = new SmtpMailTransport(
            Microsoft.Extensions.Options.Options.Create(Options(server.Port)),
            TimeProvider.System
        );
        await transport.VerifyConnectionAsync();
        AssertNoMail(server);
    }

    [Fact]
    public async Task DirectProbeFailuresAreRedacted()
    {
        await using var server = new MailTests.SmtpFixture(
            false,
            requiredAuthentication: "not-the-client-proof"
        );
        var transport = new SmtpMailTransport(
            Microsoft.Extensions.Options.Options.Create(
                Options(server.Port, "fixture", "password-canary")
            ),
            TimeProvider.System
        );
        MailConnectionVerificationException error =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyConnectionAsync()
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.DoesNotContain("password-canary", error.ToString());
        Assert.DoesNotContain(
            "sensitive-auth-failure-canary",
            error.ToString()
        );
        AssertNoMail(server);
    }

    [Fact]
    public async Task DirectTransportSnapshotsOptionsAndCannotBeDowngradedByMutation()
    {
        await using var server = new MailTests.SmtpFixture(false);
        SmtpOptions options = Options(server.Port);
        options.Security = SmtpSecurity.StartTls;
        var transport = new SmtpMailTransport(
            Microsoft.Extensions.Options.Options.Create(options),
            TimeProvider.System
        );
        options.Security = SmtpSecurity.UnencryptedLoopback;
        MailConnectionVerificationException error =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyConnectionAsync()
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        AssertNoMail(server);
    }

    private static ServiceProvider Provider(MailAuthority authority)
    {
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<ISmtpConnectionSettingsSource>(authority);
        services.AddSingleton<IMailAccessTokenSource>(authority);
        services.AddTasselliConnectedSmtp();
        return services.BuildServiceProvider();
    }

    private static MailAuthority Authority(MailAuthentication authentication)
    {
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = authentication,
            Capabilities =
                MailCapability.Send | MailCapability.VerifyConnection,
        };
        return authority;
    }

    private static SmtpOptions Options(
        int port,
        string? username = null,
        string? password = null
    ) =>
        new()
        {
            Host = "127.0.0.1",
            Port = port,
            Security = SmtpSecurity.UnencryptedLoopback,
            AllowCredentialsOverUnencryptedConnection = true,
            Username = username,
            Password = password,
        };

    private static string Plain(string username, string password) =>
        "AUTH PLAIN "
        + Convert.ToBase64String(
            Encoding.UTF8.GetBytes("\0" + username + "\0" + password)
        );

    private static void AssertNoMail(MailTests.SmtpFixture server)
    {
        Assert.False(server.Body.Task.IsCompleted);
        Assert.Empty(server.Recipients);
        Assert.DoesNotContain(server.Commands, command =>
            command.StartsWith("MAIL ", StringComparison.Ordinal)
            || command == "DATA"
        );
    }

    private static SecretProtectionScope Scope() =>
        new("cloud", ["tenant-a", "fixture", "smtp-password.v1"]);

    private static async Task SaveAsync(
        SecretProtectionTests.KeyRingDatabase database,
        ISecretProtector protector,
        SmtpOptions options
    )
    {
        await using SecretProtectionTests.KeyRingContext context =
            database.Context();
        SecretProtectionTests.StoredSecret? row =
            await context.Secrets.SingleOrDefaultAsync();
        if (row is null)
        {
            row = new();
            context.Secrets.Add(row);
        }
        row.ProtectedValue = protector.Protect(
            Scope(),
            JsonSerializer.Serialize(options)
        );
        await context.SaveChangesAsync();
    }

    private sealed class DatabaseSettings(
        SecretProtectionTests.KeyRingDatabase database,
        ISecretProtector protector
    ) : ISmtpConnectionSettingsSource
    {
        public int Reads { get; private set; }

        public async Task<SmtpConnectionSettings> ResolveAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            await using SecretProtectionTests.KeyRingContext context =
                database.Context();
            string ciphertext = (
                await context
                    .Secrets.AsNoTracking()
                    .SingleAsync(cancellationToken)
            ).ProtectedValue;
            var scope = new SecretProtectionScope(
                "cloud",
                ["tenant-a", connection.Id, "smtp-password.v1"]
            );
            return new(
                JsonSerializer.Deserialize<SmtpOptions>(
                    protector.Unprotect(scope, ciphertext)
                )!
            );
        }
    }
}
