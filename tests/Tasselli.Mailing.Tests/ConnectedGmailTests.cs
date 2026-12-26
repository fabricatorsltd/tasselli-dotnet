using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using MimeKit;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class ConnectedGmailTests
{
    private const string Mailbox = "ada@example.test";

    private static readonly ServiceProviderOptions Strict = new()
    {
        ValidateScopes = true,
        ValidateOnBuild = true,
    };

    [Fact]
    public void TheNewMembersKeepTheStoredNumbers()
    {
        Assert.Equal(
            [0, 1, 2, 3],
            new[]
            {
                MailProvider.Smtp,
                MailProvider.MicrosoftGraph,
                MailProvider.Imap,
                MailProvider.Gmail,
            }.Select(value => (int)value)
        );
        Assert.Equal(
            [0, 1, 2, 3],
            new[]
            {
                MailTokenAudience.MicrosoftGraph,
                MailTokenAudience.Smtp,
                MailTokenAudience.Imap,
                MailTokenAudience.Gmail,
            }.Select(value => (int)value)
        );
    }

    [Fact]
    public async Task AConnectionUploadsItsMimeToTheMailboxItNames()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        await using ServiceProvider provider = Services(server, authority)
            .BuildServiceProvider(Strict);
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        MailSubmission receipt = await scope
            .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
            .SubmitAsync(
                "fixture",
                null,
                Message() with
                {
                    HtmlBody = "<b>HTML</b>",
                    Bcc = ["hidden@example.test"],
                }
            );
        Assert.Equal("stable@example.test", receipt.MessageId);
        Assert.Equal("18c2f0a1b2c3d4e5", receipt.ProviderMessageId);
        Assert.Equal(MailTransportNames.Gmail, receipt.Transport);
        GmailUpload upload = Assert.Single(server.Uploads);
        Assert.Equal(Mailbox, upload.Mailbox);
        Assert.Equal("?uploadType=media", upload.Query);
        Assert.Equal("Bearer runtime-token-canary", upload.Authorization);
        Assert.Equal("message/rfc822", upload.ContentType);
        Assert.Contains(
            "\r\nBcc: hidden@example.test\r\n",
            Encoding.ASCII.GetString(upload.Body)
        );
        using MimeMessage mime = await ParseAsync(upload);
        Assert.Equal("Secret body", mime.TextBody);
        Assert.Equal("<b>HTML</b>", mime.HtmlBody);
        Assert.Equal(MailTokenAudience.Gmail, authority.RequestedAudience);
        Assert.Equal(2, authority.Rechecks);
    }

    [Theory]
    [InlineData(400, null, MailFailure.Rejected)]
    [InlineData(401, "authError", MailFailure.AuthenticationRequired)]
    [InlineData(403, "domainPolicy", MailFailure.AccessDenied)]
    [InlineData(403, "userRateLimitExceeded", MailFailure.Throttled)]
    [InlineData(403, "rateLimitExceeded", MailFailure.Throttled)]
    [InlineData(403, "dailyLimitExceeded", MailFailure.Throttled)]
    [InlineData(404, "notFound", MailFailure.Rejected)]
    [InlineData(408, null, MailFailure.UnknownOutcome)]
    [InlineData(413, null, MailFailure.MessageTooLarge)]
    [InlineData(429, "rateLimitExceeded", MailFailure.Throttled)]
    [InlineData(500, null, MailFailure.UnknownOutcome)]
    [InlineData(503, null, MailFailure.Unavailable)]
    [InlineData(504, null, MailFailure.UnknownOutcome)]
    [InlineData(202, null, MailFailure.UnknownOutcome)]
    public async Task AFailureKeepsTheMeaningItHasForTheSystemSender(
        int status,
        string? reason,
        MailFailure failure
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendStatus = status;
        server.SendBody = reason is null
            ? null
            : "{\"error\":{\"message\":\"canary\",\"errors\":[{\"reason\":\""
                + reason
                + "\"}]}}";
        MailAuthority authority = Authority();
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(status, error.StatusCode);
        Assert.Equal(reason, error.ProviderErrorCode);
        Assert.Equal(TimeSpan.FromSeconds(30), error.RetryAfter);
        Assert.Equal(MailTransportNames.Gmail, error.Transport);
        Assert.DoesNotContain("canary", error.ToString());
        Assert.DoesNotContain(Mailbox, error.ToString());
        Assert.Single(server.Uploads);
    }

    [Fact]
    public async Task ARedirectNeverForwardsTheToken()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        await using GoogleServer target = await GoogleServer.StartAsync();
        server.SendStatus = 307;
        server.Redirect =
            target.Root + "upload/gmail/v1/users/other/messages/send";
        MailAuthority authority = Authority();
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Empty(target.Uploads);
    }

    [Fact]
    public async Task ACutConnectionHasAnUnknownOutcomeAndIsNotSentAgain()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendAbort = true;
        MailAuthority authority = Authority();
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(MailFailure.UnknownOutcome, error.Failure);
        Assert.Null(error.InnerException);
        Assert.Single(server.Uploads);
    }

    [Fact]
    public async Task ACancellationAfterTheUploadHasAnUnknownOutcome()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.SendHold = true;
        MailAuthority authority = Authority();
        using ConnectedGmailTransport transport = Transport(server, authority);
        using var stop = new CancellationTokenSource();
        Task<MailSubmission> submission = transport.SubmitAsync(
            authority.Connection,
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
    public async Task ARefusedConnectionAsksForNoToken()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        authority.Active = false;
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(1, authority.Rechecks);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task AConnectionDisabledDuringTheTokenRequestSendsNothing()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        authority.OnToken = () => authority.Active = false;
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Equal(2, authority.Rechecks);
        Assert.Empty(server.Uploads);
    }

    [Theory]
    [InlineData("database", MailFailure.InvalidConfiguration)]
    [InlineData("connection", MailFailure.AuthenticationRequired)]
    [InlineData("revision", MailFailure.AuthenticationRequired)]
    [InlineData("audience", MailFailure.AuthenticationRequired)]
    [InlineData("expired", MailFailure.AuthenticationRequired)]
    public async Task ATokenOfAnotherConnectionIsNeverSent(
        string wrong,
        MailFailure failure
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        authority.Connection = authority.Connection with { DatabaseIndex = 1 };
        authority.Token = () =>
            new(
                wrong == "connection" ? "other" : "fixture",
                wrong == "database" ? (short)2 : (short)1,
                wrong == "revision" ? 0 : 1,
                wrong == "audience"
                    ? MailTokenAudience.MicrosoftGraph
                    : MailTokenAudience.Gmail,
                wrong == "expired"
                    ? DateTimeOffset.UtcNow
                    : DateTimeOffset.UtcNow.AddMinutes(5),
                "token"
            );
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(failure, error.Failure);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task ATokenOfAnotherAccountIsRefusedByTheNamedMailbox()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        server.TokenOwner = "someone-else@example.test";
        MailAuthority authority = Authority();
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(MailFailure.AccessDenied, error.Failure);
        Assert.Equal(Mailbox, Assert.Single(server.Uploads).Mailbox);
    }

    [Theory]
    [InlineData("application", MailFailure.InvalidConfiguration)]
    [InlineData("password", MailFailure.InvalidConfiguration)]
    [InlineData("me", MailFailure.InvalidConfiguration)]
    [InlineData("path", MailFailure.InvalidConfiguration)]
    [InlineData("provider", MailFailure.AccessDenied)]
    [InlineData("capability", MailFailure.AccessDenied)]
    [InlineData("sender", MailFailure.AccessDenied)]
    public async Task AConnectionItCannotUseFailsBeforeAnyQuestion(
        string wrong,
        MailFailure failure
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        MailConnection valid = authority.Connection;
        authority.Connection = wrong switch
        {
            "application" => valid with
            {
                Authentication = MailAuthentication.ApplicationOAuth,
            },
            "password" => valid with
            {
                Authentication = MailAuthentication.Password,
            },
            "me" => valid with { MailboxId = "me" },
            "path" => valid with { MailboxId = "a@example.test/../x" },
            "provider" => valid with { Provider = MailProvider.Smtp },
            "capability" => valid with { Capabilities = MailCapability.Read },
            _ => valid with { AllowedSenders = ["other@example.test"] },
        };
        using ConnectedGmailTransport transport = Transport(server, authority);
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection
        );
        Assert.Equal(failure, error.Failure);
        Assert.Equal(0, authority.Rechecks);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Uploads);
    }

    [Fact]
    public async Task AnAttachmentIsReadInTheDatabaseOfTheConnection()
    {
        byte[] content = "a,b\r\n1,2\r\n"u8.ToArray();
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        authority.Connection = authority.Connection with { DatabaseIndex = 7 };
        var source = new FileSource(content);
        using ConnectedGmailTransport transport = Transport(
            server,
            authority,
            source: source
        );
        await transport.SubmitAsync(
            authority.Connection,
            Message() with
            {
                Attachments =
                [
                    MailAttachment.FromReference(
                        "report.csv",
                        "text/csv",
                        new(
                            "report.csv",
                            "r1",
                            "1",
                            content.Length,
                            Convert.ToHexStringLower(SHA256.HashData(content))
                        )
                    ),
                ],
            }
        );
        Assert.Equal((short)7, source.DatabaseIndex);
        using MimeMessage mime = await ParseAsync(
            Assert.Single(server.Uploads)
        );
        MimePart file = Assert.IsType<MimePart>(
            Assert.Single(mime.Attachments),
            exactMatch: false
        );
        Assert.Equal("report.csv", file.FileName);
        using var decoded = new MemoryStream();
        await file.Content!.DecodeToAsync(decoded);
        Assert.Equal(content, decoded.ToArray());
    }

    [Theory]
    [InlineData(2000, null, MailSizeLimitKind.HostMime, 2000)]
    [InlineData(2000, 3000, MailSizeLimitKind.HostMime, 2000)]
    [InlineData(3000, 2000, MailSizeLimitKind.ConnectionMime, 2000)]
    [InlineData(
        64 * 1024 * 1024,
        null,
        MailSizeLimitKind.ProviderMime,
        (int)GmailOptions.MaximumUploadBytes
    )]
    public async Task TheSmallestSizeLimitIsAppliedBeforeAnyQuestion(
        int host,
        int? connection,
        MailSizeLimitKind kind,
        int maximum
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        authority.Connection = authority.Connection with
        {
            MaximumMimeBytes = connection,
        };
        using ConnectedGmailTransport transport = Transport(
            server,
            authority,
            options => options.MaximumMimeBytes = host
        );
        MailSubmissionException error = await FailureAsync(
            transport,
            authority.Connection,
            Message() with
            {
                TextBody = new string('a', maximum),
            }
        );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(kind, error.SizeViolation?.Kind);
        Assert.Equal(maximum, error.SizeViolation?.MaximumBytes);
        Assert.Equal(0, authority.Rechecks);
        Assert.Empty(server.Uploads);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARefusedTokenGoesBackToTheSourceOfTheHost(
        bool behindGraphTokens
    )
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        MailAuthority authority = Authority();
        var tokens = new CachingSource();
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<IMailAccessTokenSource>(tokens);
        if (behindGraphTokens)
        {
            services.AddTasselliGraphMail();
            services.AddTasselliGraphConnectionTokens<NoCredentials>();
        }
        services.AddTasselliConnectedGmail(options => Local(options, server));
        await using ServiceProvider provider = services.BuildServiceProvider(
            Strict
        );
        provider.GetRequiredService<IStartupValidator>().Validate();
        async Task<MailFailure?> SendAsync()
        {
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            try
            {
                await scope
                    .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
                    .SubmitAsync("fixture", null, Message());
                return null;
            }
            catch (MailSubmissionException error)
            {
                return error.Failure;
            }
        }
        Assert.Null(await SendAsync());
        server.SendStatus = 403;
        Assert.Equal(MailFailure.AccessDenied, await SendAsync());
        server.SendStatus = 401;
        Assert.Equal(MailFailure.AuthenticationRequired, await SendAsync());
        server.SendStatus = 200;
        Assert.Null(await SendAsync());
        Assert.Equal(
            [
                "Bearer host-1",
                "Bearer host-1",
                "Bearer host-1",
                "Bearer host-2",
            ],
            server.Uploads.Select(upload => upload.Authorization)
        );
    }

    [Fact]
    public async Task ATokenThatGraphRefusedGoesBackToTheSourceOfTheHost()
    {
        await using GraphServer graph = await GraphServer.StartAsync();
        MailAuthority authority = Authority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.MicrosoftGraph,
        };
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<IMailAccessTokenSource>(new CachingSource());
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = graph.Root;
            options.AllowUnencryptedLoopback = true;
        });
        services.AddTasselliGraphConnectionTokens<NoCredentials>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            Strict
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IConnectedMailTransport transport =
            scope.ServiceProvider.GetRequiredService<IConnectedMailTransport>();
        graph.Status = 401;
        await Assert.ThrowsAsync<MailSubmissionException>(() =>
            transport.SubmitAsync("fixture", null, Message())
        );
        graph.Status = 202;
        await transport.SubmitAsync("fixture", null, Message());
        Assert.Equal(
            ["Bearer host-1", "Bearer host-2"],
            graph.Requests.Select(request => request.Authorization)
        );
    }

    [Fact]
    public async Task GraphAndGmailEachSendTheirOwnConnections()
    {
        await using GoogleServer google = await GoogleServer.StartAsync();
        await using GraphServer graph = await GraphServer.StartAsync();
        MailAuthority authority = Authority();
        ServiceCollection services = Services(google, authority);
        services.AddTasselliGraphMail(options =>
        {
            options.ServiceRoot = graph.Root;
            options.AllowUnencryptedLoopback = true;
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            Strict
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IConnectedMailTransport transport =
            scope.ServiceProvider.GetRequiredService<IConnectedMailTransport>();
        await transport.SubmitAsync("fixture", null, Message());
        Assert.Single(google.Uploads);
        Assert.Empty(graph.Requests);
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.MicrosoftGraph,
        };
        await transport.SubmitAsync("fixture", null, Message());
        Assert.Single(google.Uploads);
        Assert.Single(graph.Requests);
    }

    [Fact]
    public async Task WithoutTheRegistrationAGmailConnectionIsUnavailable()
    {
        await using GoogleServer server = await GoogleServer.StartAsync();
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(Authority());
        services.AddSingleton<IMailAccessTokenSource>(Authority());
        services.AddTasselliGraphMail();
        services.AddTasselliGoogleSystemMail(options =>
        {
            options.MailboxId = GoogleServer.Mailbox;
            options.AllowedSenders.Add(Mailbox);
            options.ServiceAccount = server.ServiceAccount();
            Local(options.Gmail, server);
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            Strict
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        Assert.IsType<GraphMailTransport>(
            Assert.Single(
                scope.ServiceProvider.GetServices<IMailConnectionTransport>()
            )
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                scope
                    .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
                    .SubmitAsync("fixture", null, Message())
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Empty(server.Uploads);
        Assert.Empty(server.TokenRequests);
    }

    [Fact]
    public async Task TheSystemSenderKeepsItsOwnSettingsNextToConnections()
    {
        await using GoogleServer system = await GoogleServer.StartAsync();
        await using GoogleServer connected = await GoogleServer.StartAsync();
        ServiceCollection services = Services(connected, Authority());
        services.AddTasselliGoogleSystemMail(options =>
        {
            options.MailboxId = GoogleServer.Mailbox;
            options.AllowedSenders.Add(Mailbox);
            options.ServiceAccount = system.ServiceAccount();
            Local(options.Gmail, system);
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            Strict
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        await scope
            .ServiceProvider.GetRequiredService<IMailTransport>()
            .SubmitAsync(Message());
        await scope
            .ServiceProvider.GetRequiredService<IConnectedMailTransport>()
            .SubmitAsync("fixture", null, Message());
        Assert.Equal(
            GoogleServer.Mailbox,
            Assert.Single(system.Uploads).Mailbox
        );
        Assert.Equal(Mailbox, Assert.Single(connected.Uploads).Mailbox);
    }

    [Theory]
    [InlineData("endpoint")]
    [InlineData("attachments")]
    public async Task TheStartRefusesSettingsThatCannotWork(string wrong)
    {
        var services = new ServiceCollection();
        services.AddTasselliConnectedGmail(options =>
        {
            if (wrong == "endpoint")
            {
                options.ServiceRoot = new("https://evil.test/");
            }
        });
        if (wrong == "attachments")
        {
            services.AddTasselliMailAttachments(options =>
                options.MaximumTotalBytes = 20 * 1024 * 1024
            );
        }
        await using ServiceProvider provider = services.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                provider.GetRequiredService<IStartupValidator>().Validate()
            );
        Assert.Contains("Gmail", error.Message);
    }

    private static MailAuthority Authority() =>
        new()
        {
            Connection = new(
                "fixture",
                1,
                MailProvider.Gmail,
                MailboxOwnership.User,
                MailAuthentication.DelegatedOAuth,
                Mailbox,
                MailCapability.Send,
                [Mailbox]
            ),
        };

    private static ServiceCollection Services(
        GoogleServer server,
        MailAuthority authority
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<IMailConnectionAuthority>(authority);
        services.AddSingleton<IMailAccessTokenSource>(authority);
        services.AddTasselliConnectedGmail(options => Local(options, server));
        return services;
    }

    private static ConnectedGmailTransport Transport(
        GoogleServer server,
        MailAuthority authority,
        Action<GmailOptions>? configure = null,
        IMailAttachmentSource? source = null
    )
    {
        var options = new GmailOptions();
        Local(options, server);
        configure?.Invoke(options);
        return new(
            Options.Create(options),
            authority,
            authority,
            TimeProvider.System,
            null,
            source
        );
    }

    private static void Local(GmailOptions options, GoogleServer server)
    {
        options.ServiceRoot = server.Root;
        options.AllowUnencryptedLoopback = true;
        // Wide, so a loaded machine never times out a send.
        options.TimeoutMilliseconds = 60000;
    }

    private static Task<MailSubmissionException> FailureAsync(
        ConnectedGmailTransport transport,
        MailConnection connection,
        OutgoingMail? message = null
    ) =>
        Assert.ThrowsAsync<MailSubmissionException>(() =>
            transport.SubmitAsync(connection, message ?? Message())
        );

    private static async Task<MimeMessage> ParseAsync(GmailUpload upload)
    {
        using var bytes = new MemoryStream(upload.Body);
        return await MimeMessage.LoadAsync(bytes);
    }

    private static OutgoingMail Message() =>
        new(
            "stable@example.test",
            Mailbox,
            ["recipient@example.test"],
            "Subject",
            "Secret body"
        );

    private sealed class FileSource(byte[] content) : IMailAttachmentSource
    {
        public short? DatabaseIndex { get; private set; }

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            DatabaseIndex = request.DatabaseIndex;
            return Task.FromResult<Stream?>(new MemoryStream(content));
        }
    }

    private sealed class CachingSource
        : IMailAccessTokenSource,
            IRefusedTokenSource
    {
        private MailAccessToken? _token;
        private int _issued;

        public Task<MailAccessToken> GetAsync(
            MailConnection connection,
            MailTokenAudience audience,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _token ??= new(
                    connection.Id,
                    connection.DatabaseIndex,
                    connection.Revision,
                    audience,
                    DateTimeOffset.UtcNow.AddHours(1),
                    "host-" + ++_issued
                )
            );

        public void Invalidate(MailAccessToken token)
        {
            if (ReferenceEquals(token, _token))
            {
                _token = null;
            }
        }
    }

    private sealed class NoCredentials : IGraphConnectionCredentials
    {
        public Task<GraphApplicationCredential?> OpenAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) => Task.FromResult<GraphApplicationCredential?>(null);
    }
}
