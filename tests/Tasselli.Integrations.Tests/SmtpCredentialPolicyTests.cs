using Fabricators.Application.Mailing;
using Fabricators.Mailing.MailKit;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class SmtpCredentialPolicyTests
{
    [Theory]
    [InlineData(SmtpSecurity.UnencryptedLoopback)]
    [InlineData(SmtpSecurity.UnencryptedTrustedRelay)]
    public void PasswordsRequireSeparatePlaintextOptIn(SmtpSecurity security)
    {
        var options = new SmtpOptions
        {
            Host = "127.0.0.1",
            Security = security,
            Username = "fixture",
            Password = "fixture-password",
        };
        Assert.False(options.AllowCredentialsOverUnencryptedConnection);
        Assert.False(options.IsValid());
        Assert.Throws<OptionsValidationException>(() =>
            new SmtpMailTransport(Options.Create(options), TimeProvider.System)
        );
        options.Security = SmtpSecurity.StartTls;
        Assert.True(options.IsValid());
        options.Security = SmtpSecurity.Tls;
        Assert.True(options.IsValid());
    }

    [Theory]
    [InlineData(MailAuthentication.Password, SmtpSecurity.UnencryptedLoopback)]
    [InlineData(
        MailAuthentication.Password,
        SmtpSecurity.UnencryptedTrustedRelay
    )]
    [InlineData(
        MailAuthentication.DelegatedOAuth,
        SmtpSecurity.UnencryptedLoopback
    )]
    [InlineData(
        MailAuthentication.DelegatedOAuth,
        SmtpSecurity.UnencryptedTrustedRelay
    )]
    [InlineData(
        MailAuthentication.ApplicationOAuth,
        SmtpSecurity.UnencryptedLoopback
    )]
    [InlineData(
        MailAuthentication.ApplicationOAuth,
        SmtpSecurity.UnencryptedTrustedRelay
    )]
    public async Task ProbesAndSubmissionsRejectCredentialsBeforeTokenAcquisitionOrNetwork(
        MailAuthentication authentication,
        SmtpSecurity security
    )
    {
        await using var server = new MailTests.SmtpFixture(false);
        MailAuthority authority = Authority(
            server.Port,
            authentication,
            security,
            false
        );
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System,
            authority
        );
        MailConnectionVerificationException probe =
            await Assert.ThrowsAsync<MailConnectionVerificationException>(() =>
                transport.VerifyAsync(authority.Connection)
            );
        MailSubmissionException submission =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, probe.Failure);
        Assert.Equal(MailFailure.InvalidConfiguration, submission.Failure);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Commands);
        Assert.False(server.Authentication.Task.IsCompleted);
        Assert.False(server.Body.Task.IsCompleted);
    }

    [Theory]
    [InlineData(MailAuthentication.Password)]
    [InlineData(MailAuthentication.DelegatedOAuth)]
    [InlineData(MailAuthentication.ApplicationOAuth)]
    public async Task ExplicitPlaintextOptInAuthenticatesForProbesAndSubmissions(
        MailAuthentication authentication
    )
    {
        await using var probeServer = new MailTests.SmtpFixture(false);
        MailAuthority authority = Authority(
            probeServer.Port,
            authentication,
            SmtpSecurity.UnencryptedTrustedRelay,
            true
        );
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System,
            authority
        );
        await transport.VerifyAsync(authority.Connection);
        Assert.True(probeServer.Authentication.Task.IsCompletedSuccessfully);
        Assert.False(probeServer.Body.Task.IsCompleted);

        await using var sendServer = new MailTests.SmtpFixture(false);
        authority.Smtp = authority.Smtp with
        {
            Options = OptionsFor(
                sendServer.Port,
                authentication,
                SmtpSecurity.UnencryptedTrustedRelay,
                true
            ),
        };
        await transport.SubmitAsync(authority.Connection, Message());
        Assert.True(sendServer.Authentication.Task.IsCompletedSuccessfully);
        Assert.Contains("Body", await sendServer.Body.Task);
    }

    private static MailAuthority Authority(
        int port,
        MailAuthentication authentication,
        SmtpSecurity security,
        bool allow
    )
    {
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = authentication,
            Capabilities =
                MailCapability.Send | MailCapability.VerifyConnection,
        };
        authority.Smtp = new(
            OptionsFor(port, authentication, security, allow),
            authentication == MailAuthentication.Password
                ? null
                : "sender@example.test"
        );
        return authority;
    }

    private static SmtpOptions OptionsFor(
        int port,
        MailAuthentication authentication,
        SmtpSecurity security,
        bool allow
    ) =>
        new()
        {
            Host = "127.0.0.1",
            Port = port,
            Security = security,
            Username =
                authentication == MailAuthentication.Password
                    ? "fixture"
                    : null,
            Password =
                authentication == MailAuthentication.Password
                    ? "fixture-password"
                    : null,
            AllowCredentialsOverUnencryptedConnection = allow,
        };

    private static OutgoingMail Message() =>
        new(
            "credential-policy@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Fixture",
            "Body"
        );
}
