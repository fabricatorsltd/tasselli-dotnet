using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphMailTests
{
    [Fact]
    public async Task ScopedAuthoritiesAndTokensAreNotCapturedByAnotherCaller()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var services = new ServiceCollection();
        services.AddScoped<IMailConnectionAuthority, MailAuthority>();
        services.AddScoped<IMailAccessTokenSource>(provider =>
            (MailAuthority)
                provider.GetRequiredService<IMailConnectionAuthority>()
        );
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = server.Root;
            options.AllowUnencryptedLoopback = true;
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
        await using AsyncServiceScope first = provider.CreateAsyncScope();
        await using AsyncServiceScope second = provider.CreateAsyncScope();
        var firstAuthority = (MailAuthority)
            first.ServiceProvider.GetRequiredService<IMailConnectionAuthority>();
        var secondAuthority = (MailAuthority)
            second.ServiceProvider.GetRequiredService<IMailConnectionAuthority>();
        Assert.NotSame(firstAuthority, secondAuthority);
        secondAuthority.Active = false;
        await first
            .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
            .SubmitAsync("fixture", null, Message());
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            second
                .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
                .SubmitAsync("fixture", null, Message())
        );
        Assert.Single(server.Requests);
        Assert.Equal(1, firstAuthority.Rechecks);
        Assert.Equal(0, secondAuthority.Rechecks);
    }

    [Theory]
    [InlineData(MailAuthentication.ApplicationOAuth, MailboxOwnership.Service)]
    [InlineData(MailAuthentication.DelegatedOAuth, MailboxOwnership.User)]
    public async Task GraphSubmitsCompleteMimeThroughTheAuthorizedConnection(
        MailAuthentication authentication,
        MailboxOwnership ownership
    )
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Authentication = authentication,
            Ownership = ownership,
        };
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<IMailAccessTokenSource>(authority);
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = server.Root;
            options.AllowUnencryptedLoopback = true;
        });
        await using ServiceProvider provider = services.BuildServiceProvider();
        var message = new OutgoingMail(
            "stable-id@example.test",
            "sender@example.test",
            ["to@example.test"],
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
            .SubmitAsync(authority.Connection.Id, null, message);
        Assert.Equal(message.MessageId, receipt.MessageId);
        Assert.Equal(MailTransportNames.Graph, receipt.Transport);
        Assert.Equal(
            Guid.Parse("acfe1588-7469-4b15-97c2-fbe205eb8b83"),
            receipt.ProviderRequestId
        );
        (
            string Path,
            string Authorization,
            string ContentType,
            string Mime
        ) request = Assert.Single(server.Requests);
        Assert.Equal(authority.Connection.MailboxId, request.Path);
        Assert.Equal("Bearer runtime-token-canary", request.Authorization);
        Assert.StartsWith("text/plain", request.ContentType);
        using var bytes = new MemoryStream(
            Convert.FromBase64String(request.Mime)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes);
        Assert.Equal("Plain", mime.TextBody);
        Assert.Equal("<b>HTML</b>", mime.HtmlBody);
        Assert.Equal(
            "cc@example.test",
            Assert.Single(mime.Cc.Mailboxes).Address
        );
        Assert.Equal(
            "private@example.test",
            Assert.Single(mime.Bcc.Mailboxes).Address
        );
        Assert.Equal(
            "reply@example.test",
            Assert.Single(mime.ReplyTo.Mailboxes).Address
        );
        Assert.Equal(message.InReplyTo, mime.InReplyTo);
        Assert.Equal(message.References, mime.References);
        Assert.Equal(
            MailTokenAudience.MicrosoftGraph,
            authority.RequestedAudience
        );
        Assert.Equal(1, authority.Rechecks);
    }

    [Theory]
    [InlineData(400, MailFailure.Rejected)]
    [InlineData(401, MailFailure.AuthenticationRequired)]
    [InlineData(403, MailFailure.AccessDenied)]
    [InlineData(404, MailFailure.Rejected)]
    [InlineData(413, MailFailure.MessageTooLarge)]
    [InlineData(429, MailFailure.Throttled)]
    [InlineData(500, MailFailure.UnknownOutcome)]
    [InlineData(503, MailFailure.Unavailable)]
    [InlineData(504, MailFailure.UnknownOutcome)]
    public async Task HttpFailuresAreBoundedAndNeverSilentlyRetried(
        int status,
        MailFailure failure
    )
    {
        await using GraphServer server = await GraphServer.StartAsync();
        server.Status = status;
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        if (status is 429 or 503)
        {
            Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        }
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("sensitive-provider", error.ToString());
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task ConnectedGraphKeepsOnlyABoundedErrorCode()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        server.Status = 400;
        server.ErrorBody =
            "{\"error\":{\"code\":\"ErrorInvalidRecipients\",\"message\":\"sensitive-provider-message\"}}";
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Equal("ErrorInvalidRecipients", error.ProviderErrorCode);
        Assert.DoesNotContain("sensitive-provider", error.ToString());
        server.ErrorBody = "\"BareJsonString\"";
        error = await Assert.ThrowsAsync<MailSubmissionException>(() =>
            transport.SubmitAsync(authority.Connection, Message())
        );
        Assert.Null(error.ProviderErrorCode);
    }

    [Fact]
    public async Task RedirectsNeverForwardBearerCredentials()
    {
        await using GraphServer origin = await GraphServer.StartAsync();
        await using GraphServer target = await GraphServer.StartAsync();
        origin.Status = 307;
        origin.Redirect = target.Root + "users/other/sendMail";
        var authority = new MailAuthority();
        using GraphMailTransport transport = origin.Transport(authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Empty(target.Requests);
    }

    [Fact]
    public async Task AResponseLostAfterSubmissionHasUnknownOutcomeWithoutResend()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        server.Abort = true;
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Single(server.Requests);
    }

    [Fact]
    public async Task CancellationAfterTheServerReadsMailDoesNotClaimItWasNotSent()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        server.Hold = true;
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        Task<MailSubmission> submission = transport.SubmitAsync(
            authority.Connection,
            Message(),
            stop.Token
        );
        await server.Arrived.Task.WaitAsync(stop.Token);
        await stop.CancelAsync();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() => submission);
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Single(server.Requests);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("connection")]
    [InlineData("revision")]
    [InlineData("audience")]
    public async Task TokensMustMatchTheConnectionRevisionAndAudience(
        string invalid
    )
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority
        {
            Token = () =>
                new(
                    invalid == "connection" ? "other" : "fixture",
                    null,
                    invalid == "revision" ? 0 : 1,
                    invalid == "audience"
                        ? MailTokenAudience.Imap
                        : MailTokenAudience.MicrosoftGraph,
                    invalid == "expired"
                        ? DateTimeOffset.UtcNow
                        : DateTimeOffset.UtcNow.AddMinutes(5),
                    "token"
                ),
        };
        using GraphMailTransport transport = server.Transport(authority);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task RevocationDuringTokenAcquisitionPreventsNetworkSubmission()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        authority.OnToken = () => authority.Active = false;
        using GraphMailTransport transport = server.Transport(authority);
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            transport.SubmitAsync(authority.Connection, Message())
        );
        Assert.Empty(server.Requests);
    }

    [Fact]
    public async Task SenderCapabilityAndMailboxPathCannotBypassAdmission()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using GraphMailTransport transport = server.Transport(authority);
        foreach (
            MailConnection connection in new[]
            {
                authority.Connection with
                {
                    AllowedSenders = ["other@example.test"],
                },
                authority.Connection with
                {
                    Capabilities = MailCapability.Read,
                },
                authority.Connection with
                {
                    MailboxId = ".",
                },
                authority.Connection with
                {
                    MailboxId = "..",
                },
                authority.Connection with
                {
                    MailboxId = "../other/sendMail?x=1",
                },
            }
        )
        {
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(connection, Message())
            );
        }
        Assert.Empty(server.Requests);
    }

    [Theory]
    [InlineData("https://evil.test/v1.0/", false)]
    [InlineData("http://graph.microsoft.com/v1.0/", false)]
    [InlineData("http://localhost:123/v1.0/", true)]
    [InlineData("https://token@graph.microsoft.com/v1.0/", false)]
    [InlineData("https://graph.microsoft.com/v1.0/?token=x", false)]
    public void UntrustedEndpointsAreRejected(string root, bool loopback) =>
        Assert.False(
            new GraphMailOptions
            {
                ServiceRoot = new(root),
                AllowUnencryptedLoopback = loopback,
            }.IsValid()
        );

    [Fact]
    public void SensitiveMailAndTokenStateIsRedacted()
    {
        var token = new MailAccessToken(
            "fixture",
            null,
            1,
            MailTokenAudience.MicrosoftGraph,
            DateTimeOffset.UtcNow,
            "secret-token"
        );
        Assert.DoesNotContain("secret-token", token.ToString());
        Assert.DoesNotContain("secret-token", JsonSerializer.Serialize(token));
        Assert.DoesNotContain("Secret body", Message().ToString());
        Assert.DoesNotContain(
            "secret-cursor",
            new MailboxReadCursor(
                "fixture",
                null,
                MailProvider.Imap,
                "mailbox@example.test",
                "folder",
                "secret-cursor"
            ).ToString()
        );
    }

    private static OutgoingMail Message() =>
        new(
            "stable@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Secret body"
        );
}
