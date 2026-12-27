using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GraphSystemMailTests
{
    [Fact]
    public async Task DisallowedSenderFailsBeforeTokenOrGraphRequests()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        From = "someone@mail.example.com",
                    }
                )
            );
        Assert.Equal(MailFailure.AccessDenied, error.Failure);
        Assert.Equal(MailTransportNames.Graph, error.Transport);
        Assert.Empty(tokens.Requests);
        Assert.Empty(graph.Requests);
    }

    [Fact]
    public async Task InvalidInlineImagesFailBeforeTokenOrGraphRequests()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        HtmlBody = "<p>No reference</p>",
                        InlineImages =
                        [
                            new("logo", "image/gif", [.. "GIF89a"u8]),
                        ],
                    }
                )
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Empty(tokens.Requests);
        Assert.Empty(graph.Requests);
    }

    [Fact]
    public async Task AllowedSenderPostsBase64MimeToTheConfiguredMailbox()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmission receipt = await transport.SubmitAsync(
            Message() with
            {
                From = "Example Product <NoReply@mail.example.com>",
            }
        );
        await transport.SubmitAsync(Message());
        Assert.Equal("system@mail.example.com", receipt.MessageId);
        Assert.Equal(MailTransportNames.Graph, receipt.Transport);
        Assert.Equal(
            Guid.Parse("acfe1588-7469-4b15-97c2-fbe205eb8b83"),
            receipt.ProviderRequestId
        );
        Assert.Single(tokens.Requests);
        Assert.Equal(2, graph.Requests.Count);
        (
            string Path,
            string Authorization,
            string ContentType,
            string Mime
        ) request = graph.Requests.First();
        Assert.Equal("noreply@mail.example.com", request.Path);
        Assert.Equal("Bearer app-token-1", request.Authorization);
        Assert.StartsWith("text/plain", request.ContentType);
        using var bytes = new MemoryStream(
            Convert.FromBase64String(request.Mime)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes);
        Assert.Equal(
            "NoReply@mail.example.com",
            Assert.Single(mime.From.Mailboxes).Address
        );
        Assert.Equal("Welcome", mime.Subject);
        Assert.Equal("Plain", mime.TextBody?.TrimEnd());
    }

    [Theory]
    [InlineData(400, MailFailure.Rejected, "ErrorInvalidRecipients")]
    [InlineData(
        401,
        MailFailure.AuthenticationRequired,
        "InvalidAuthenticationToken"
    )]
    [InlineData(403, MailFailure.AccessDenied, "ErrorAccessDenied")]
    [InlineData(404, MailFailure.Rejected, "ResourceNotFound")]
    [InlineData(413, MailFailure.MessageTooLarge, "RequestEntityTooLarge")]
    [InlineData(429, MailFailure.Throttled, "ApplicationThrottled")]
    [InlineData(503, MailFailure.Unavailable, null)]
    [InlineData(504, MailFailure.UnknownOutcome, null)]
    public async Task GraphStatusesMapToExplicitOutcomes(
        int status,
        MailFailure failure,
        string? code
    )
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        graph.Status = status;
        graph.ErrorBody =
            "{\"error\":{\"code\":\""
            + (code ?? "ServiceUnavailable")
            + "\",\"message\":\"sensitive-provider-message-canary\"}}";
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        if (status is 429 or 503 or 504)
        {
            Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        }
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("canary", error.ToString());
        Assert.Single(graph.Requests);
    }

    [Theory]
    [InlineData("{\"error\":{\"code\":\"Bad code\\r\\nInjected\"}}")]
    [InlineData("{\"error\":{\"code\":42}}")]
    [InlineData("{\"error\":")]
    [InlineData("not json sensitive-provider-body-canary")]
    public async Task UnsafeOrMalformedErrorBodiesYieldNoProviderCode(
        string body
    )
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        graph.Status = 400;
        graph.ErrorBody = body;
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Null(error.ProviderErrorCode);
        Assert.DoesNotContain("Injected", error.ToString());
        Assert.DoesNotContain("canary", error.ToString());
    }

    [Fact]
    public async Task SendsKeepTheOldTokenWhenTheEarlyRefreshFails()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        var clock = new ManualClock();
        using GraphApplicationTokenSource source = new(tokens.Options(), clock);
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source,
            clock: clock
        );
        await transport.SubmitAsync(Message());
        clock.Now = clock.Now.AddMinutes(55);
        tokens.Status = 503;
        await transport.SubmitAsync(Message());
        await GraphApplicationTokenTests.WaitForAsync(() =>
            tokens.Requests.Count == 2
        );
        await transport.SubmitAsync(Message());
        Assert.All(graph.Requests, request =>
            Assert.Equal("Bearer app-token-1", request.Authorization)
        );
        Assert.Equal(3, graph.Requests.Count);
        Assert.Equal(2, tokens.Requests.Count);
    }

    [Fact]
    public async Task GraphAuthenticationFailuresDropTheCachedToken()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        graph.Status = 401;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        graph.Status = 202;
        await transport.SubmitAsync(Message());
        Assert.Equal(
            ["Bearer app-token-1", "Bearer app-token-2"],
            graph.Requests.Select(request => request.Authorization)
        );
        Assert.Equal(2, tokens.Requests.Count);
    }

    [Theory]
    [InlineData("\"NoReply@mail.example.com\" <attacker@evil.test>", false)]
    [InlineData("<@evil.test:NoReply@mail.example.com>", false)]
    [InlineData("NOREPLY@mail.example.com", true)]
    [InlineData("\"Someone Else\" <noreply@mail.example.com>", true)]
    public async Task SenderFormsAreComparedOnTheParsedAddressOnly(
        string from,
        bool allowed
    )
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        OutgoingMail message = Message() with { From = from };
        if (allowed)
        {
            await transport.SubmitAsync(message);
            Assert.Single(graph.Requests);
        }
        else
        {
            MailSubmissionException error =
                await Assert.ThrowsAsync<MailSubmissionException>(() =>
                    transport.SubmitAsync(message)
                );
            Assert.True(
                error.Failure
                    is MailFailure.AccessDenied
                        or MailFailure.Rejected
            );
            Assert.Empty(tokens.Requests);
            Assert.Empty(graph.Requests);
        }
    }

    [Fact]
    public async Task TimeoutAfterSubmissionHasUnknownOutcomeWithoutResend()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        graph.Hold = true;
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source,
            timeoutMilliseconds: 1000
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics?.Cause);
        // A loaded machine can time out before the mail arrives; either way
        // the outcome is unknown and the mail is not sent again.
        Assert.True(graph.Requests.Count <= 1);
    }

    [Fact]
    public async Task CancellationAfterSubmissionHasUnknownOutcomeWithoutResend()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        graph.Hold = true;
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        // The caller's cancellation, once Graph has the mail, in place of a
        // timeout that a loaded machine could reach before the mail arrives;
        // the send maps both to the same outcome.
        using var stop = new CancellationTokenSource();
        Task<MailSubmission> submission = transport.SubmitAsync(
            Message(),
            stop.Token
        );
        await Task.WhenAny(graph.Arrived.Task, submission);
        await stop.CancelAsync();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() => submission);
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Single(graph.Requests);
    }

    [Fact]
    public async Task TokenFailuresStopBeforeGraph()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        tokens.Status = 400;
        tokens.ErrorCode = "unauthorized_client";
        using GraphApplicationTokenSource source = new(
            tokens.Options(),
            TimeProvider.System
        );
        using GraphSystemMailTransport transport = Transport(
            graph,
            tokens,
            source
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Equal("unauthorized_client", error.ProviderErrorCode);
        Assert.Empty(graph.Requests);
    }

    [Fact]
    public async Task RegistrationRejectsASecondTransportAndValidatesOnStart()
    {
        await using TokenServer tokens = await TokenServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        var smtpFirst = new ServiceCollection();
        smtpFirst.AddTasselliMail(options => options.Host = "127.0.0.1");
        Assert.Throws<InvalidOperationException>(() =>
            smtpFirst.AddTasselliGraphSystemMail(options =>
                Configure(options, graph, tokens.Options())
            )
        );
        Assert.DoesNotContain(smtpFirst, service =>
            service.ServiceType
            == typeof(IConfigureOptions<GraphSystemMailOptions>)
        );
        Assert.Throws<InvalidOperationException>(() =>
            smtpFirst.AddTasselliMail(options => options.Host = "127.0.0.1")
        );
        var keyed = new ServiceCollection();
        keyed.AddKeyedSingleton<IMailTransport>("archive", (_, _) =>
            throw new NotSupportedException()
        );
        keyed.AddTasselliGraphSystemMail(options =>
            Configure(options, graph, tokens.Options())
        );

        var services = new ServiceCollection();
        services.AddTasselliGraphSystemMail(options =>
            Configure(options, graph, tokens.Options())
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliMail(options => options.Host = "127.0.0.1")
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliGraphSystemMail(options =>
                Configure(options, graph, tokens.Options())
            )
        );
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
        provider.GetRequiredService<IStartupValidator>().Validate();
        IMailTransport transport =
            provider.GetRequiredService<IMailTransport>();
        Assert.IsType<GraphSystemMailTransport>(transport);
        await transport.SubmitAsync(Message());
        Assert.Single(graph.Requests);

        var invalid = new ServiceCollection();
        invalid.AddTasselliGraphSystemMail(options =>
        {
            Configure(options, graph, tokens.Options());
            options.AllowedSenders.Clear();
        });
        await using ServiceProvider rejected = invalid.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            rejected.GetRequiredService<IStartupValidator>().Validate()
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("../other/sendMail?x=1")]
    [InlineData("mailbox/other")]
    public void MailboxPathsAreValidated(string mailbox)
    {
        var options = new GraphSystemMailOptions();
        Configure(
            options,
            null,
            new()
            {
                TenantId = "mail.example.com",
                ClientId = GraphApplicationTokenTests.ClientId,
                ClientSecret = GraphApplicationTokenTests.Secret,
            }
        );
        Assert.True(options.IsValid());
        options.MailboxId = mailbox;
        Assert.False(options.IsValid());
        Assert.DoesNotContain(
            GraphApplicationTokenTests.Secret,
            options.ToString()
        );
    }

    private static GraphSystemMailTransport Transport(
        GraphServer graph,
        TokenServer tokens,
        GraphApplicationTokenSource source,
        int timeoutMilliseconds = 60000,
        TimeProvider? clock = null
    )
    {
        var options = new GraphSystemMailOptions();
        Configure(options, graph, tokens.Options());
        options.Graph.TimeoutMilliseconds = timeoutMilliseconds;
        return new(
            Options.Create(options),
            source,
            clock ?? TimeProvider.System
        );
    }

    private static void Configure(
        GraphSystemMailOptions options,
        GraphServer? graph,
        GraphApplicationTokenOptions application
    )
    {
        options.MailboxId = "noreply@mail.example.com";
        options.AllowedSenders.Add("NoReply@mail.example.com");
        options.Application = application;
        if (graph is not null)
        {
            options.Graph.ServiceRoot = graph.Root;
            options.Graph.AllowUnencryptedLoopback = true;
        }
    }

    private static OutgoingMail Message() =>
        new(
            "system@mail.example.com",
            "NoReply@mail.example.com",
            ["creator@example.test"],
            "Welcome",
            "Plain"
        );
}
