using System.Collections.Immutable;
using Microsoft.AspNetCore.DataProtection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Mailing.MailKit;
using Tasselli.Security.DataProtection;

namespace Tasselli.Integrations.Tests;

public sealed class MailPasswordSealTests
{
    private const string Password = "password-canary";

    private static readonly SecretProtectionScope Scope = new(
        "product",
        ["mailbox", "fixture", "password.v1"]
    );

    private readonly DataProtectionSecretProtector _protector = new(
        new EphemeralDataProtectionProvider()
    );

    [Theory]
    [InlineData("mail.example.test", 993, "ada", true)]
    [InlineData("MAIL.Example.test.", 993, "ada", true)]
    [InlineData("other.example.test", 993, "ada", false)]
    [InlineData("mail.example.test", 143, "ada", false)]
    [InlineData("mail.example.test", 993, "Ada", false)]
    [InlineData("", 993, "ada", false)]
    public void APasswordOpensForItsServerOnly(
        string host,
        int port,
        string user,
        bool opens
    )
    {
        string stored = Seal("mail.example.test", 993, "ada");
        string Open() =>
            _protector.OpenMailPassword(Scope, host, port, user, stored);
        if (opens)
        {
            Assert.Equal(Password, Open());
            return;
        }
        MailSubmissionException error = Assert.Throws<MailSubmissionException>(
            Open
        );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.DoesNotContain(
            Password,
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void APasswordStoredWithoutAServerStillOpensAndCanBeSealed()
    {
        string old = _protector.Protect(Scope, Password);
        string opened = _protector.OpenMailPassword(
            Scope,
            "mail.example.test",
            993,
            "ada",
            old
        );
        Assert.Equal(Password, opened);
        string sealedNow = Seal("mail.example.test", 993, "ada", opened);
        Assert.Throws<MailSubmissionException>(() =>
            _protector.OpenMailPassword(
                Scope,
                "other.example.test",
                993,
                "ada",
                sealedNow
            )
        );
    }

    [Fact]
    public async Task AFolderListOfAnotherServerNeverGetsTheStoredPassword()
    {
        await using var mailbox = new ImapFixture();
        ImapConnectionSettings saved = mailbox.Settings;
        string stored = Seal(
            saved.Host,
            saved.Port,
            saved.UserName!,
            saved.Password!
        );
        mailbox.Open = now =>
            now with
            {
                Password = _protector.OpenMailPassword(
                    Scope,
                    now.Host,
                    now.Port,
                    now.UserName!,
                    stored
                ),
            };
        Assert.NotEmpty(await mailbox.Reader.ListFoldersAsync("fixture", null));
        int commands = mailbox.Server.Commands.Count;

        mailbox.Settings = saved with { Host = "127.0.0.1" };
        await ImapFixture.FailsAsync(
            MailFailure.InvalidConfiguration,
            MailTransportCause.Configuration,
            () => mailbox.Reader.ListFoldersAsync("fixture", null)
        );
        Assert.Equal(commands, mailbox.Server.Commands.Count);
    }

    [Fact]
    public async Task AMailAndACheckThroughAnotherServerNeverGetTheStoredPassword()
    {
        string stored = Seal("mail.example.test", 587, "ada");
        await using var smtp = new MailTests.SmtpFixture(false);
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = MailAuthentication.Password,
            Capabilities =
                MailCapability.Send | MailCapability.VerifyConnection,
        };
        var transport = new ConnectedSmtpTransport(
            new Source(_protector, stored, smtp.Port),
            authority,
            TimeProvider.System
        );

        MailSubmissionException sent =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    new(
                        "seal@example.test",
                        authority.Connection.AllowedSenders[0],
                        ["ada@example.test"],
                        "Subject",
                        "Body"
                    )
                )
            );
        Assert.Equal(MailFailure.InvalidConfiguration, sent.Failure);
        MailConnectionVerificationException check =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyAsync(authority.Connection)
            );
        Assert.Equal(MailFailure.InvalidConfiguration, check.Failure);
        Assert.Empty(smtp.Commands);
    }

    private string Seal(
        string host,
        int port,
        string user,
        string password = Password
    ) => _protector.SealMailPassword(Scope, host, port, user, password);

    private sealed class Source(
        ISecretProtector protector,
        string stored,
        int port
    ) : ISmtpConnectionSettingsSource
    {
        public Task<SmtpConnectionSettings> ResolveAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new SmtpConnectionSettings(
                    new()
                    {
                        Host = "127.0.0.1",
                        Port = port,
                        Security = SmtpSecurity.UnencryptedLoopback,
                        AllowCredentialsOverUnencryptedConnection = true,
                        Username = "ada",
                        Password = protector.OpenMailPassword(
                            Scope,
                            "127.0.0.1",
                            port,
                            "ada",
                            stored
                        ),
                    }
                )
            );
    }
}
