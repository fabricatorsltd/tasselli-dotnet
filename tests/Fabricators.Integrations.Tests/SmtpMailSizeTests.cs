using System.Globalization;
using System.Text;
using Fabricators.Application.Mailing;
using Fabricators.Mailing.MailKit;
using Microsoft.Extensions.Options;
using MimeKit;

namespace Fabricators.Integrations.Tests;

public sealed class SmtpMailSizeTests
{
    [Theory]
    [InlineData(null, 256, MailSizeLimitKind.HostMime)]
    [InlineData(0L, 256, MailSizeLimitKind.HostMime)]
    [InlineData(256L, 5000, MailSizeLimitKind.ProviderMime)]
    public async Task SizeIsCheckedBeforeTheEnvelopeEvenWithoutAdvertisedSize(
        long? providerLimit,
        long hostLimit,
        MailSizeLimitKind kind
    )
    {
        await using var server = new MailTests.SmtpFixture(
            false,
            maximumSize: providerLimit
        );
        var transport = new SmtpMailTransport(
            Options.Create(Settings(server.Port, hostLimit)),
            TimeProvider.System
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        Subject = new('x', 200),
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(kind, error.SizeViolation?.Kind);
        Assert.Equal(256, error.SizeViolation?.MaximumBytes);
        Assert.True(error.SizeViolation?.ObservedMinimumBytes > 256);
        Assert.Null(error.InnerException);
        Assert.False(server.Body.Task.IsCompleted);
        Assert.DoesNotContain(server.Commands, command =>
            command.StartsWith("MAIL ", StringComparison.Ordinal)
            || command.StartsWith("RCPT ", StringComparison.Ordinal)
            || command == "DATA"
        );
    }

    [Theory]
    [InlineData(256L, 5000L, MailSizeLimitKind.ConnectionMime)]
    [InlineData(5000L, 256L, MailSizeLimitKind.HostMime)]
    public async Task RuntimeConnectionCanOnlyTightenTheHostBudget(
        long connectionLimit,
        long hostLimit,
        MailSizeLimitKind kind
    )
    {
        await using var server = new MailTests.SmtpFixture(false);
        var authority = new MailAuthority();
        authority.Connection = authority.Connection with
        {
            Provider = MailProvider.Smtp,
            Authentication = MailAuthentication.Anonymous,
            MaximumMimeBytes = connectionLimit,
        };
        authority.Smtp = new(Settings(server.Port, hostLimit));
        var transport = new ConnectedSmtpTransport(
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
                        Subject = new('x', 200),
                    }
                )
            );
        Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
        Assert.Equal(kind, error.SizeViolation?.Kind);
        Assert.False(server.Body.Task.IsCompleted);
        Assert.DoesNotContain(server.Commands, command =>
            command.StartsWith("MAIL ", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task AdvertisedSizeEqualsActualEncodedMimeAndHidesBcc()
    {
        await using var server = new MailTests.SmtpFixture(false);
        var transport = new SmtpMailTransport(
            Options.Create(Settings(server.Port, 5000)),
            TimeProvider.System
        );
        OutgoingMail message = Message() with
        {
            Subject = "Città e 日本語",
            TextBody = ".First\r\nCittà e 日本語\r\n.Last",
            HtmlBody = "<b>Città e 日本語</b>",
            Bcc = ["blind@example.test"],
        };
        await transport.SubmitAsync(message);
        long bytes = await server.MimeBytes.Task;
        string command = Assert.Single(server.Commands, value =>
            value.StartsWith("MAIL ", StringComparison.Ordinal)
        );
        Assert.EndsWith(
            "SIZE=" + bytes.ToString(CultureInfo.InvariantCulture),
            command
        );
        Assert.True(bytes > message.TextBody.Length + message.HtmlBody.Length);
        using var wire = new MemoryStream(
            Encoding.ASCII.GetBytes(await server.Body.Task)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(wire);
        Assert.Contains("日本語", mime.TextBody);
        Assert.StartsWith(".First", mime.TextBody);
        Assert.Empty(mime.Bcc);
        Assert.Contains(server.Recipients, value =>
            value.Contains("blind@example.test", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task ExactLimitIsAcceptedAndOneByteLessIsRejected()
    {
        long bytes;
        await using (var server = new MailTests.SmtpFixture(false))
        {
            var transport = new SmtpMailTransport(
                Options.Create(Settings(server.Port, 5000)),
                TimeProvider.System
            );
            await transport.SubmitAsync(Message());
            bytes = await server.MimeBytes.Task;
        }
        foreach (long limit in new[] { bytes, bytes - 1 })
        {
            await using var server = new MailTests.SmtpFixture(
                false,
                maximumSize: limit
            );
            var transport = new SmtpMailTransport(
                Options.Create(Settings(server.Port, 5000)),
                TimeProvider.System
            );
            if (limit == bytes)
            {
                await transport.SubmitAsync(Message());
                Assert.Equal(bytes, await server.MimeBytes.Task);
            }
            else
            {
                MailSubmissionException error =
                    await Assert.ThrowsAsync<MailSubmissionException>(() =>
                        transport.SubmitAsync(Message())
                    );
                Assert.Equal(MailFailure.MessageTooLarge, error.Failure);
                Assert.False(server.Body.Task.IsCompleted);
            }
        }
    }

    [Fact]
    public async Task ConfiguredLargerBodyIsSentOnceWithoutSplitting()
    {
        await using var server = new MailTests.SmtpFixture(
            false,
            maximumSize: 4_000_000
        );
        var transport = new SmtpMailTransport(
            Options.Create(Settings(server.Port, 4_000_000)),
            TimeProvider.System
        );
        string body = string.Concat(
            Enumerable.Repeat("Large body\r\n", 100_000)
        );
        Assert.True(body.Length > 1_048_576);
        await transport.SubmitAsync(Message() with { TextBody = body });
        Assert.Single(server.Commands, command => command == "DATA");
        Assert.Single(server.Commands, command =>
            command.StartsWith("MAIL ", StringComparison.Ordinal)
        );
        using var wire = new MemoryStream(
            Encoding.ASCII.GetBytes(await server.Body.Task)
        );
        using MimeMessage mime = await MimeMessage.LoadAsync(wire);
        Assert.Equal(
            body.ReplaceLineEndings("\n"),
            Assert.IsType<string>(mime.TextBody).ReplaceLineEndings("\n")
        );
    }

    [Fact]
    public async Task HostBudgetIsSnapshottedAndInvalidBudgetsFailConfiguration()
    {
        await using var server = new MailTests.SmtpFixture(false);
        SmtpOptions settings = Settings(server.Port, 256);
        var transport = new SmtpMailTransport(
            Options.Create(settings),
            TimeProvider.System
        );
        settings.MaximumMimeBytes = 5000;
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync(
                    Message() with
                    {
                        Subject = new('x', 200),
                    }
                )
            );
        Assert.Equal(256, error.SizeViolation?.MaximumBytes);
        foreach (long limit in new[] { 0L, -1L })
        {
            Assert.Throws<OptionsValidationException>(() =>
                new SmtpMailTransport(
                    Options.Create(Settings(server.Port, limit)),
                    TimeProvider.System
                )
            );
        }
    }

    private static SmtpOptions Settings(int port, long limit) =>
        new()
        {
            Host = "127.0.0.1",
            Port = port,
            Security = SmtpSecurity.UnencryptedLoopback,
            MaximumMimeBytes = limit,
        };

    private static OutgoingMail Message() =>
        new(
            "size@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        );
}
