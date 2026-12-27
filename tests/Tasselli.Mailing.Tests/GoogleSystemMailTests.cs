using System.Collections.Immutable;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class GoogleSystemMailTests
{
    private static readonly ImmutableArray<byte> Png =
    [
        0x89,
        0x50,
        0x4E,
        0x47,
        0x0D,
        0x0A,
        0x1A,
        0x0A,
        .. new byte[3000],
    ];

    [Fact]
    public async Task AllowedSenderUploadsRawCrlfMimeToTheDelegatedMailbox()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmission receipt = await transport.SubmitAsync(
            Message() with
            {
                From = "Example Product <NoReply@mail.example.com>",
                Bcc = ["hidden@example.test"],
            }
        );
        await transport.SubmitAsync(Message());
        Assert.Equal("system@mail.example.com", receipt.MessageId);
        Assert.Equal("18c2f0a1b2c3d4e5", receipt.ProviderMessageId);
        Assert.Equal(MailTransportNames.Gmail, receipt.Transport);
        Assert.Null(receipt.ProviderRequestId);
        Assert.Single(server.TokenRequests);
        Assert.Equal(2, server.Uploads.Count);
        GmailUpload upload = server.Uploads.First();
        Assert.Equal(GoogleServer.Mailbox, upload.Mailbox);
        Assert.Equal("?uploadType=media", upload.Query);
        Assert.Equal("Bearer google-token-1", upload.Authorization);
        Assert.Equal("message/rfc822", upload.ContentType);
        Assert.Equal(upload.Body.Length, upload.ContentLength);
        Assert.Empty(upload.Cookie);
        string wire = Encoding.ASCII.GetString(upload.Body);
        Assert.DoesNotContain("\n", wire.Replace("\r\n", ""));
        Assert.Contains("\r\nBcc: hidden@example.test\r\n", wire);
        using var bytes = new MemoryStream(upload.Body);
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes);
        Assert.Equal(
            "NoReply@mail.example.com",
            Assert.Single(mime.From.Mailboxes).Address
        );
        Assert.Equal("Welcome", mime.Subject);
        Assert.Equal("Plain", mime.TextBody?.TrimEnd());
    }

    [Fact]
    public async Task DisallowedSenderFailsBeforeTokenOrGmailRequests()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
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
        Assert.Equal(MailTransportNames.Gmail, error.Transport);
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
    }

    [Theory]
    [InlineData("\"NoReply@mail.example.com\" <attacker@evil.test>", false)]
    [InlineData("<@evil.test:NoReply@mail.example.com>", false)]
    [InlineData("noreply@mail.example.com.evil.test", false)]
    [InlineData("NOREPLY@mail.example.com", true)]
    [InlineData("\"Someone Else\" <noreply@mail.example.com>", true)]
    [InlineData("alias@mail.example.com", true)]
    public async Task SenderFormsAreComparedOnTheParsedAddressOnly(
        string from,
        bool allowed
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        OutgoingMail message = Message() with { From = from };
        if (allowed)
        {
            await transport.SubmitAsync(message);
            Assert.Single(server.Uploads);
            return;
        }
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(message)
            );
        Assert.True(
            error.Failure is MailFailure.AccessDenied or MailFailure.Rejected
        );
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
    }

    [Theory]
    [InlineData(
        400,
        MailFailure.Rejected,
        "{\"error\":{\"code\":400,\"message\":\"canary\",\"errors\":[{\"reason\":\"invalidArgument\",\"message\":\"canary\"}],\"status\":\"INVALID_ARGUMENT\"}}",
        "invalidArgument"
    )]
    [InlineData(
        400,
        MailFailure.Rejected,
        "{\"error\":{\"code\":400,\"message\":\"canary\",\"status\":\"FAILED_PRECONDITION\"}}",
        "FAILED_PRECONDITION"
    )]
    [InlineData(
        401,
        MailFailure.AuthenticationRequired,
        "{\"error\":{\"code\":401,\"errors\":[{\"reason\":\"authError\"}],\"status\":\"UNAUTHENTICATED\"}}",
        "authError"
    )]
    [InlineData(
        403,
        MailFailure.Throttled,
        "{\"error\":{\"code\":403,\"errors\":[{\"reason\":\"userRateLimitExceeded\"}]}}",
        "userRateLimitExceeded"
    )]
    [InlineData(
        403,
        MailFailure.Throttled,
        "{\"error\":{\"code\":403,\"errors\":[{\"reason\":\"rateLimitExceeded\"}],\"status\":\"PERMISSION_DENIED\"}}",
        "rateLimitExceeded"
    )]
    [InlineData(
        403,
        MailFailure.Throttled,
        "{\"error\":{\"code\":403,\"errors\":[{\"reason\":\"dailyLimitExceeded\"}]}}",
        "dailyLimitExceeded"
    )]
    [InlineData(
        403,
        MailFailure.AccessDenied,
        "{\"error\":{\"code\":403,\"errors\":[{\"reason\":\"domainPolicy\"}]}}",
        "domainPolicy"
    )]
    [InlineData(
        403,
        MailFailure.AccessDenied,
        "{\"error\":{\"code\":403,\"status\":\"rateLimitExceeded_x\"}}",
        "rateLimitExceeded_x"
    )]
    [InlineData(
        404,
        MailFailure.Rejected,
        "{\"error\":{\"code\":404,\"errors\":[{\"reason\":\"notFound\"}]}}",
        "notFound"
    )]
    [InlineData(413, MailFailure.MessageTooLarge, null, null)]
    [InlineData(
        429,
        MailFailure.Throttled,
        "{\"error\":{\"code\":429,\"errors\":[{\"reason\":\"rateLimitExceeded\"}]}}",
        "rateLimitExceeded"
    )]
    [InlineData(500, MailFailure.UnknownOutcome, null, null)]
    [InlineData(503, MailFailure.Unavailable, null, null)]
    [InlineData(504, MailFailure.UnknownOutcome, null, null)]
    [InlineData(408, MailFailure.UnknownOutcome, null, null)]
    [InlineData(302, MailFailure.InvalidConfiguration, null, null)]
    [InlineData(202, MailFailure.UnknownOutcome, null, null)]
    public async Task GmailStatusesMapToExplicitOutcomes(
        int status,
        MailFailure failure,
        string? body,
        string? code
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendStatus = status;
        server.SendBody = body;
        server.Redirect = status == 302 ? "https://evil.test/" : null;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(code, error.ProviderErrorCode);
        Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        Assert.Null(error.InnerException);
        Assert.DoesNotContain("canary", error.ToString());
        Assert.Single(server.Uploads);
    }

    [Theory]
    [InlineData(
        "{\"error\":{\"errors\":[{\"reason\":\"bad reason\\r\\nInjected\"}]}}"
    )]
    [InlineData("{\"error\":{\"status\":\"" + "x\\u0000\"}}")]
    [InlineData("{\"error\":{\"code\":400}}")]
    [InlineData("{\"error\":{\"errors\":[42],\"status\":42}}")]
    [InlineData("{\"error\":")]
    [InlineData("not json sensitive-provider-body-canary")]
    public async Task UnsafeOrMalformedErrorBodiesYieldNoProviderCode(
        string body
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendStatus = 400;
        server.SendBody = body;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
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
    public async Task OversizedErrorBodiesYieldNoProviderCode()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendStatus = 400;
        server.SendBody =
            "{\"pad\":\""
            + new string('x', 20000)
            + "\",\"error\":{\"status\":\"INVALID_ARGUMENT\"}}";
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Null(error.ProviderErrorCode);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{\"id\":42}")]
    [InlineData("{\"id\":\"bad id\\r\\nInjected\"}")]
    [InlineData("[]")]
    public async Task AcceptedSendsWithUnreadableBodiesStillSucceed(string body)
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendBody = body;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmission receipt = await transport.SubmitAsync(Message());
        Assert.Equal("system@mail.example.com", receipt.MessageId);
        Assert.Null(receipt.ProviderMessageId);
        Assert.Single(server.Uploads);
    }

    [Fact]
    public async Task GmailAuthenticationFailuresDropTheCachedToken()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        server.SendStatus = 401;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.AuthenticationRequired, error.Failure);
        server.SendStatus = 200;
        await transport.SubmitAsync(Message());
        Assert.Equal(
            ["Bearer google-token-1", "Bearer google-token-2"],
            server.Uploads.Select(upload => upload.Authorization)
        );
        Assert.Equal(2, server.TokenRequests.Count);
    }

    [Fact]
    public async Task ForbiddenSendsKeepTheCachedToken()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        server.SendStatus = 403;
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            transport.SubmitAsync(Message())
        );
        server.SendStatus = 200;
        await transport.SubmitAsync(Message());
        Assert.Single(server.TokenRequests);
    }

    [Fact]
    public async Task SendsKeepTheOldTokenWhenTheEarlyRefreshFails()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.ExpiresIn = 3600;
        var clock = new ManualClock();
        using GoogleServiceAccountTokenSource source = server.Source(clock);
        using GoogleSystemMailTransport transport = Transport(
            server,
            source,
            clock: clock
        );
        await transport.SubmitAsync(Message());
        clock.Now = clock.Now.AddMinutes(55);
        server.TokenStatus = 503;
        await transport.SubmitAsync(Message());
        await GraphApplicationTokenTests.WaitForAsync(() =>
            server.TokenRequests.Count == 2
        );
        await transport.SubmitAsync(Message());
        Assert.All(server.Uploads, upload =>
            Assert.Equal("Bearer google-token-1", upload.Authorization)
        );
        Assert.Equal(3, server.Uploads.Count);
        Assert.Equal(2, server.TokenRequests.Count);
    }

    [Fact]
    public async Task TokenFailuresStopBeforeGmail()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenStatus = 401;
        server.TokenErrorCode = "unauthorized_client";
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Equal("unauthorized_client", error.ProviderErrorCode);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task TimeoutAfterSubmissionHasUnknownOutcomeWithoutResend()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendHold = true;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(
            server,
            source,
            timeoutMilliseconds: 1000
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Equal(MailTransportCause.Timeout, error.Diagnostics?.Cause);
        // A loaded machine can time out before the upload arrives; either
        // way the outcome is unknown and the mail is not sent again.
        Assert.True(server.Uploads.Count <= 1);
    }

    [Fact]
    public async Task CancellationAfterSubmissionHasUnknownOutcomeWithoutResend()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendHold = true;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        // The caller's cancellation, once Gmail has the mail, in place of a
        // timeout that a loaded machine could reach before the mail arrives;
        // the send maps both to the same outcome.
        using var stop = new CancellationTokenSource();
        Task<MailSubmission> submission = transport.SubmitAsync(
            Message(),
            stop.Token
        );
        await Task.WhenAny(server.UploadArrived.Task, submission);
        await stop.CancelAsync();
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() => submission);
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Single(server.Uploads);
    }

    [Fact]
    public async Task DroppedConnectionAfterSubmissionHasUnknownOutcome()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendAbort = true;
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(Message())
            );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Null(error.InnerException);
        Assert.Single(server.Uploads);
    }

    [Fact]
    public async Task InlineImagesAreCarriedInTheUpload()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        await transport.SubmitAsync(
            Message() with
            {
                HtmlBody = "<img src=\"cid:logo\">",
                InlineImages =
                [
                    new("logo", "image/png", Png) { FileName = "logo.png" },
                ],
            }
        );
        using var bytes = new MemoryStream(Assert.Single(server.Uploads).Body);
        using MimeMessage mime = await MimeMessage.LoadAsync(bytes);
        MimePart logo = mime
            .BodyParts.OfType<MimePart>()
            .Single(part => part.ContentId == "logo");
        Assert.Equal("image/png", logo.ContentType.MimeType);
        Assert.Equal(
            ContentDisposition.Inline,
            logo.ContentDisposition?.Disposition
        );
        using var content = new MemoryStream();
        await logo.Content!.DecodeToAsync(content);
        Assert.Equal([.. Png], content.ToArray());
        Assert.IsType<MultipartRelated>(
            Assert.IsType<MultipartAlternative>(mime.Body)[1]
        );
    }

    [Fact]
    public async Task ListUnsubscribeHeadersAreCarriedInTheUpload()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        await transport.SubmitAsync(
            Message() with
            {
                ListUnsubscribe = MailListUnsubscribeTests.OneClick(),
            }
        );
        MailListUnsubscribeTests.AssertOneClick(
            Encoding.ASCII.GetString(Assert.Single(server.Uploads).Body)
        );
    }

    [Fact]
    public async Task InvalidInlineImagesFailBeforeTokenOrGmailRequests()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(server, source);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        HtmlBody = "<p>No reference</p>",
                        InlineImages = [new("logo", "image/png", Png)],
                    }
                )
            );
        Assert.Equal(MailFailure.Rejected, error.Failure);
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task HostMimeBudgetIsEnforcedBeforeTokenOrHttp()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(
            server,
            source,
            maximumMimeBytes: 2000
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        HtmlBody = "<img src=\"cid:logo\">",
                        InlineImages = [new("logo", "image/png", Png)],
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.HostMime, error.SizeViolation?.Kind);
        Assert.Equal(2000, error.SizeViolation?.MaximumBytes);
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task GmailUploadLimitIsInclusiveAndAppliesAboveTheHostBudget()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using GoogleServiceAccountTokenSource source = server.Source();
        using GoogleSystemMailTransport transport = Transport(
            server,
            source,
            maximumMimeBytes: 64L * 1024 * 1024,
            timeoutMilliseconds: 60000
        );
        OutgoingMail exact = await SizedAsync(GmailOptions.MaximumUploadBytes);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    exact with
                    {
                        TextBody = exact.TextBody + "a",
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(MailSizeLimitKind.ProviderMime, error.SizeViolation?.Kind);
        Assert.Equal(
            GmailOptions.MaximumUploadBytes,
            error.SizeViolation?.MaximumBytes
        );
        Assert.Empty(server.TokenRequests);
        Assert.Empty(server.Uploads);
        await transport.SubmitAsync(exact);
        GmailUpload upload = Assert.Single(server.Uploads);
        Assert.Equal(GmailOptions.MaximumUploadBytes, upload.Body.Length);
        Assert.Equal(GmailOptions.MaximumUploadBytes, upload.ContentLength);
    }

    [Fact]
    public async Task RegistrationRejectsASecondTransportAndValidatesOnStart()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        var smtpFirst = new ServiceCollection();
        smtpFirst.AddTasselliMail(options => options.Host = "127.0.0.1");
        Assert.Throws<InvalidOperationException>(() =>
            smtpFirst.AddTasselliGoogleSystemMail(options =>
                Configure(options, server)
            )
        );

        var services = new ServiceCollection();
        services.AddTasselliGoogleSystemMail(options =>
            Configure(options, server)
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliMail(options => options.Host = "127.0.0.1")
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliGraphSystemMail(_ => { })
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
        Assert.IsType<GoogleSystemMailTransport>(transport);
        Assert.Equal(
            GoogleServer.Mailbox,
            provider
                .GetRequiredService<GoogleServiceAccountTokenSource>()
                .DelegatedUser
        );
        await transport.SubmitAsync(Message());
        Assert.Single(server.Uploads);

        var invalid = new ServiceCollection();
        invalid.AddTasselliGoogleSystemMail(options =>
        {
            Configure(options, server);
            options.AllowedSenders.Clear();
        });
        await using ServiceProvider rejected = invalid.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            rejected.GetRequiredService<IStartupValidator>().Validate()
        );
    }

    [Fact]
    public async Task TransportRejectsATokenSourceForAnotherMailbox()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        using var source = new GoogleServiceAccountTokenSource(
            server.ServiceAccount(),
            "other@mail.example.com",
            TimeProvider.System
        );
        Assert.Throws<OptionsValidationException>(() =>
            Transport(server, source)
        );
        using GoogleServiceAccountTokenSource upper = new(
            server.ServiceAccount(),
            GoogleServer.Mailbox.ToUpperInvariant(),
            TimeProvider.System
        );
        using GoogleSystemMailTransport transport = Transport(server, upper);
    }

    [Fact]
    public void GmailEndpointMailboxAndLimitsAreValidated()
    {
        Assert.True(new GmailOptions().IsValid());
        foreach (
            Action<GmailOptions> change in new Action<GmailOptions>[]
            {
                options => options.ServiceRoot = new("https://evil.test/"),
                options =>
                    options.ServiceRoot = new("http://gmail.googleapis.com/"),
                options =>
                    options.ServiceRoot = new(
                        "https://gmail.googleapis.com:8443/"
                    ),
                options =>
                    options.ServiceRoot = new(
                        "https://gmail.googleapis.com/gmail/v1/"
                    ),
                options =>
                    options.ServiceRoot = new("https://www.googleapis.com/"),
                options => options.ServiceRoot = new("http://127.0.0.1:5000/"),
                options => options.TimeoutMilliseconds = 999,
                options => options.TimeoutMilliseconds = 120001,
                options => options.MaximumMimeBytes = 0,
            }
        )
        {
            var options = new GmailOptions();
            change(options);
            Assert.False(options.IsValid());
        }
        var loopback = new GmailOptions
        {
            ServiceRoot = new("http://[::1]:5000/"),
            AllowUnencryptedLoopback = true,
        };
        Assert.True(loopback.IsValid());
        foreach (
            string mailbox in new[]
            {
                "",
                ".",
                "me",
                "noreply@mail.example.com/../x",
                "noreply@mail.example.com?x=1",
                "Name <noreply@mail.example.com>",
            }
        )
        {
            var options = new GoogleSystemMailOptions();
            Configure(options, null);
            Assert.True(options.IsValid());
            options.MailboxId = mailbox;
            Assert.False(options.IsValid());
        }
    }

    private static async Task<OutgoingMail> SizedAsync(long target)
    {
        // Lines stay below the 7bit limit so each added character is one MIME byte.
        string line = new string('a', 76) + "\r\n";
        var text = new StringBuilder(checked((int)target));
        while (text.Length < target - 4096)
        {
            text.Append(line);
        }
        OutgoingMail message = Message() with { TextBody = text.ToString() };
        long missing = target - await MeasureAsync(message);
        for (; missing > 2 * line.Length; missing -= line.Length)
        {
            text.Append(line);
        }
        text.Append('a', (int)missing - 2).Append("\r\n");
        message = message with { TextBody = text.ToString() };
        Assert.Equal(target, await MeasureAsync(message));
        return message;
    }

    private static async Task<long> MeasureAsync(OutgoingMail message)
    {
        using MimeMessage mime = MailMessageComposer.Create(message);
        FormatOptions format = FormatOptions.Default.Clone();
        format.NewLineFormat = NewLineFormat.Dos;
        format.HiddenHeaders.Remove(HeaderId.Bcc);
        return await MailMimeSize.MeasureAsync(
            mime,
            format,
            new MailSizeLimit(long.MaxValue)
        );
    }

    private static GoogleSystemMailTransport Transport(
        GoogleServer server,
        GoogleServiceAccountTokenSource source,
        int timeoutMilliseconds = 60000,
        TimeProvider? clock = null,
        long? maximumMimeBytes = null
    )
    {
        var options = new GoogleSystemMailOptions();
        Configure(options, server);
        options.Gmail.TimeoutMilliseconds = timeoutMilliseconds;
        if (maximumMimeBytes is { } maximum)
        {
            options.Gmail.MaximumMimeBytes = maximum;
        }
        return new(
            Options.Create(options),
            source,
            clock ?? TimeProvider.System
        );
    }

    private static void Configure(
        GoogleSystemMailOptions options,
        GoogleServer? server
    )
    {
        options.MailboxId = GoogleServer.Mailbox;
        options.AllowedSenders.Add("NoReply@mail.example.com");
        options.AllowedSenders.Add("Alias@mail.example.com");
        if (server is null)
        {
            options.ServiceAccount.ClientEmail = GoogleServer.ClientEmail;
            options.ServiceAccount.PrivateKeyPem = GoogleServer.PrivateKeyPem;
            return;
        }
        options.ServiceAccount = server.ServiceAccount();
        options.Gmail.ServiceRoot = server.Root;
        options.Gmail.AllowUnencryptedLoopback = true;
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
