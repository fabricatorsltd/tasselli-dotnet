using System.Text;
using Microsoft.Extensions.DependencyInjection;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.MailKit;

namespace Tasselli.Integrations.Tests;

public sealed class ConnectedSmtpTests
{
    [Fact]
    public async Task OAuthUsernamesCannotInjectSaslFields()
    {
        MailAuthority authority = Authority(
            1,
            MailAuthentication.DelegatedOAuth
        );
        authority.Smtp = authority.Smtp with
        {
            OAuthUsername = "user\u0001auth=Bearer injected",
        };
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System,
            authority
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Equal(MailTransportNames.Smtp, error.Transport);
        Assert.Null(authority.RequestedAudience);
    }

    [Theory]
    [InlineData(MailAuthentication.Anonymous)]
    [InlineData(MailAuthentication.Password)]
    [InlineData(MailAuthentication.DelegatedOAuth)]
    [InlineData(MailAuthentication.ApplicationOAuth)]
    public async Task ConnectedSmtpUsesTheSelectedCredentialsAndHidesBccOnTheWire(
        MailAuthentication mode
    )
    {
        await using var server = new MailTests.SmtpFixture(false);
        MailAuthority authority = Authority(server.Port, mode);
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<IMailAccessTokenSource>(authority);
        services.AddSingleton<ISmtpConnectionSettingsSource>(authority);
        services.AddTasselliConnectedSmtp();
        await using ServiceProvider provider = services.BuildServiceProvider();
        var message = new OutgoingMail(
            "connected@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Hello",
            "Plain",
            "<b>HTML</b>"
        )
        {
            Cc = ["cc@example.test"],
            Bcc = ["private@example.test"],
            ReplyTo = ["reply@example.test"],
            InReplyTo = "parent@example.test",
            References = ["parent@example.test"],
        };
        MailSubmission receipt = await provider
            .GetRequiredService<IConnectedMailTransport>()
            .SubmitAsync("fixture", null, message);
        Assert.Equal(message.MessageId, receipt.MessageId);
        Assert.Equal(MailTransportNames.Smtp, receipt.Transport);
        string wire = await server.Body.Task.WaitAsync(
            TimeSpan.FromSeconds(60)
        );
        using var stream = new MemoryStream(Encoding.ASCII.GetBytes(wire));
        using MimeMessage mime = await MimeMessage.LoadAsync(stream);
        Assert.Empty(mime.Bcc);
        Assert.Equal("Plain", mime.TextBody?.TrimEnd());
        Assert.Equal("<b>HTML</b>", mime.HtmlBody?.TrimEnd());
        Assert.Equal("parent@example.test", mime.InReplyTo);
        Assert.Contains(server.Recipients, command =>
            command.Contains("private@example.test", StringComparison.Ordinal)
        );
        Assert.Equal(2, authority.Rechecks);
        if (
            mode
            is MailAuthentication.DelegatedOAuth
                or MailAuthentication.ApplicationOAuth
        )
        {
            string command = await server.Authentication.Task.WaitAsync(
                TimeSpan.FromSeconds(60)
            );
            Assert.StartsWith("AUTH XOAUTH2 ", command);
            string sasl = Encoding.UTF8.GetString(
                Convert.FromBase64String(command[13..])
            );
            Assert.Contains("user=sender@example.test", sasl);
            Assert.Contains("auth=Bearer runtime-token-canary", sasl);
            Assert.Equal(MailTokenAudience.Smtp, authority.RequestedAudience);
        }
        else if (mode == MailAuthentication.Password)
        {
            string command = await server.Authentication.Task.WaitAsync(
                TimeSpan.FromSeconds(60)
            );
            Assert.StartsWith("AUTH PLAIN ", command);
        }
        else
        {
            Assert.False(server.Authentication.Task.IsCompleted);
        }
    }

    [Fact]
    public async Task RejectedRecipientsAreReportedWithoutRawSmtpReplies()
    {
        await using var server = new MailTests.SmtpFixture(true);
        MailAuthority authority = Authority(server.Port);
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.DoesNotContain("recipient rejected", error.Message);
        Assert.Null(error.InnerException);
    }

    [Fact]
    public async Task SmtpDisconnectAfterDataIsAnUnknownOutcome()
    {
        await using var server = new MailTests.SmtpFixture(false, abort: true);
        MailAuthority authority = Authority(server.Port);
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.True(server.Body.Task.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task UnknownOrDeniedConnectionsDoNotResolveTransportCredentials()
    {
        var authority = new MailAuthority { Active = false };
        var router = new ConnectedMailTransport(authority, []);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                router.SubmitAsync("fixture", null, Message())
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        authority.Active = true;
        error = await Assert.ThrowsAsync<MailSubmissionException>(() =>
            router.SubmitAsync("unknown", null, Message())
        );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
    }

    [Fact]
    public void HeaderInjectionAndDefaultCollectionsAreRejectedBeforeNetworkCalls()
    {
        foreach (
            OutgoingMail message in new[]
            {
                Message() with
                {
                    Cc = ["valid@example.test\r\nBcc: injected@example.test"],
                },
                Message() with
                {
                    InReplyTo = "parent\r\ninjected",
                },
                Message() with
                {
                    References = default,
                },
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                MailMessageComposer.Create(message)
            );
        }
    }

    [Fact]
    public async Task ASenderListNobodyCanReadIsAnErrorOfTheConnection()
    {
        MailAuthority authority = Authority(1);
        var transport = new ConnectedSmtpTransport(
            authority,
            authority,
            TimeProvider.System
        );
        async Task<MailFailure> FailureAsync(
            MailConnection connection,
            OutgoingMail mail
        ) =>
            (
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(connection, mail)
                )
            ).Failure;

        Assert.Equal(
            MailFailure.InvalidConfiguration,
            await FailureAsync(
                authority.Connection with
                {
                    AllowedSenders = ["not an address, at all"],
                },
                Message()
            )
        );
        Assert.Equal(
            MailFailure.Rejected,
            await FailureAsync(
                authority.Connection,
                Message() with
                {
                    From = "not an address, at all",
                }
            )
        );
    }

    private static MailAuthority Authority(
        int port,
        MailAuthentication mode = MailAuthentication.Anonymous
    )
    {
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = mode,
        };
        var settings = new SmtpOptions
        {
            Host = "127.0.0.1",
            Port = port,
            Security = SmtpSecurity.UnencryptedLoopback,
            AllowCredentialsOverUnencryptedConnection = true,
            // A wide limit, so a loaded machine never times out a test
            // that is not about timeouts.
            TimeoutMilliseconds = 60_000,
            Username =
                mode == MailAuthentication.Password
                    ? "sender@example.test"
                    : null,
            Password =
                mode == MailAuthentication.Password ? "test-password" : null,
        };
        authority.Smtp = new(
            settings,
            mode
                is MailAuthentication.DelegatedOAuth
                    or MailAuthentication.ApplicationOAuth
                ? "sender@example.test"
                : null
        );
        return authority;
    }

    private static OutgoingMail Message() =>
        new(
            "connected@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        );
}
