using Fabricators.Application.Mailing;
using Fabricators.Mailing.MicrosoftGraph;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Integrations.Tests;

public sealed class GraphMailSizeTests
{
    [Theory]
    [InlineData(256L, null, 4000000L, MailSizeLimitKind.HostMime)]
    [InlineData(256L, 5000L, 4000000L, MailSizeLimitKind.HostMime)]
    [InlineData(5000L, 256L, 4000000L, MailSizeLimitKind.ConnectionMime)]
    [InlineData(5000L, null, 256L, MailSizeLimitKind.ProviderRequest)]
    public async Task MimeAndBase64RequestBudgetsFailBeforeTokenAcquisitionOrHttp(
        long hostLimit,
        long? connectionLimit,
        long requestLimit,
        MailSizeLimitKind kind
    )
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            MaximumMimeBytes = connectionLimit,
        };
        using var transport = new GraphMailTransport(
            Options.Create(Settings(server, hostLimit, requestLimit)),
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(kind, error.SizeViolation?.Kind);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
        Assert.DoesNotContain("body-canary", error.ToString());
    }

    [Fact]
    public async Task Base64ExpansionAndProviderCeilingCannotBeBypassedByRaisingMimeBudget()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using var transport = new GraphMailTransport(
            Options.Create(Settings(server, 10_000_000, 4_000_000)),
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection,
                    Message() with
                    {
                        TextBody = new('x', 3_100_000),
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(
            MailSizeLimitKind.ProviderRequest,
            error.SizeViolation?.Kind
        );
        Assert.Equal(4_000_000, error.SizeViolation?.MaximumBytes);
        Assert.Null(authority.RequestedAudience);
        Assert.Empty(server.Requests);
        Assert.False(Settings(server, 10_000_000, 4_000_001).IsValid());
    }

    [Fact]
    public async Task RaisedBudgetSendsOneCompleteLargeMessageAndPreservesBcc()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        using var transport = new GraphMailTransport(
            Options.Create(Settings(server, 2_500_000, 4_000_000)),
            authority,
            authority,
            TimeProvider.System
        );
        string body = string.Concat(
            Enumerable.Repeat("Large body\r\n", 100_000)
        );
        await transport.SubmitAsync(
            authority.Connection,
            Message() with
            {
                TextBody = body,
                Bcc = ["blind@example.test"],
            }
        );
        (
            string Path,
            string Authorization,
            string ContentType,
            string Mime
        ) request = Assert.Single(server.Requests);
        byte[] bytes = Convert.FromBase64String(request.Mime);
        Assert.True(bytes.Length > 1_048_576);
        Assert.Equal(4 * ((bytes.Length + 2) / 3), request.Mime.Length);
        using var stream = new MemoryStream(bytes);
        using MimeMessage mime = await MimeMessage.LoadAsync(stream);
        Assert.Equal(
            body.ReplaceLineEndings("\n"),
            Assert.IsType<string>(mime.TextBody).ReplaceLineEndings("\n")
        );
        Assert.Equal(
            "blind@example.test",
            Assert.Single(mime.Bcc.Mailboxes).Address
        );
    }

    [Fact]
    public async Task RequestLimitIsSnapshottedAndZeroOrNegativeLimitsFail()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        GraphMailOptions settings = Settings(server, 5000, 256);
        using var transport = new GraphMailTransport(
            Options.Create(settings),
            authority,
            authority,
            TimeProvider.System
        );
        settings.MaximumRequestBytes = 4_000_000;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
        Assert.Equal(256, error.SizeViolation?.MaximumBytes);
        Assert.Empty(server.Requests);
        foreach (long limit in new[] { 0L, -1L })
        {
            Assert.False(Settings(server, limit, 4000).IsValid());
            Assert.False(Settings(server, 5000, limit).IsValid());
            authority.Connection = authority.Connection with
            {
                MaximumMimeBytes = limit,
            };
            error = await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(authority.Connection, Message())
            );
            Assert.Equal(MailFailure.AccessDenied, error.Failure);
        }
    }

    [Fact]
    public async Task ForgedConnectionBudgetStillRequiresCurrentAuthority()
    {
        await using GraphServer server = await GraphServer.StartAsync();
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            MaximumMimeBytes = 256,
        };
        using var transport = new GraphMailTransport(
            Options.Create(Settings(server, 5000, 4_000_000)),
            authority,
            authority,
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    authority.Connection with
                    {
                        MaximumMimeBytes = 5000,
                    },
                    Message()
                )
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
        Assert.Empty(server.Requests);
        Assert.Equal(1, authority.Rechecks);
    }

    private static GraphMailOptions Settings(
        GraphServer server,
        long mimeLimit,
        long requestLimit
    ) =>
        new()
        {
            ServiceRoot = server.Root,
            AllowUnencryptedLoopback = true,
            MaximumMimeBytes = mimeLimit,
            MaximumRequestBytes = requestLimit,
        };

    private static OutgoingMail Message() =>
        new(
            "size@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            new('x', 200),
            "body-canary"
        );
}
