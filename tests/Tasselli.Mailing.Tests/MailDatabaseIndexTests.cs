using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;
using Tasselli.Mailing.Google;
using Tasselli.Mailing.MailKit;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

public sealed class MailDatabaseIndexTests
{
    [Fact]
    public async Task TheAuthorityAndTheAdapterSeeTheNamedDatabase()
    {
        var authority = new MailAuthority { Connection = Connection(2) };
        var adapter = new RecordingAdapter();
        var transport = new ConnectedMailTransport(authority, [adapter]);
        await transport.SubmitAsync("fixture", 2, Message());
        Assert.Equal((short)2, adapter.Connection!.DatabaseIndex);
    }

    [Fact]
    public async Task AConnectionOfAnotherDatabaseIsRefusedAsInvalidConfiguration()
    {
        var adapter = new RecordingAdapter();
        // The authority answers, but from database 1 when 2 was asked.
        var wrong = new IndexIgnoringAuthority(Connection(1));
        var transport = new ConnectedMailTransport(wrong, [adapter]);
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync("fixture", 2, Message())
            );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        Assert.Null(adapter.Connection);
        // An authority that sets no index fails every send of a tenant host.
        var unset = new IndexIgnoringAuthority(Connection(null));
        error = await Assert.ThrowsAsync<MailSubmissionException>(() =>
            new ConnectedMailTransport(unset, [adapter]).SubmitAsync(
                "fixture",
                2,
                Message()
            )
        );
        Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
    }

    [Fact]
    public async Task AnIdInAnotherDatabaseIsUnknown()
    {
        var authority = new MailAuthority { Connection = Connection(1) };
        var transport = new ConnectedMailTransport(
            authority,
            [new RecordingAdapter()]
        );
        MailSubmissionException error =
            await Assert.ThrowsAsync<MailSubmissionException>(() =>
                transport.SubmitAsync("fixture", 2, Message())
            );
        Assert.Equal(MailFailure.Unavailable, error.Failure);
    }

    [Theory]
    [InlineData(MailProvider.Smtp)]
    [InlineData(MailProvider.MicrosoftGraph)]
    [InlineData(MailProvider.Gmail)]
    public async Task ADirectSendResolvesReferencesInTheNamedDatabase(
        MailProvider provider
    )
    {
        var source = new RecordingSource();
        var authority = new MailAuthority
        {
            Connection = Connection(5) with
            {
                Provider = provider,
                Authentication =
                    provider == MailProvider.Smtp
                        ? MailAuthentication.Anonymous
                        : MailAuthentication.DelegatedOAuth,
            },
        };
        using var graph = new GraphMailTransport(
            Options.Create(new GraphMailOptions()),
            authority,
            authority,
            TimeProvider.System,
            null,
            source
        );
        using var gmail = new ConnectedGmailTransport(
            Options.Create(new GmailOptions()),
            authority,
            authority,
            TimeProvider.System,
            null,
            source
        );
        IMailConnectionTransport adapter = provider switch
        {
            MailProvider.Smtp => new ConnectedSmtpTransport(
                authority,
                authority,
                TimeProvider.System,
                authority,
                null,
                source
            ),
            MailProvider.Gmail => gmail,
            _ => graph,
        };
        var transport = new ConnectedMailTransport(authority, [adapter]);
        OutgoingMail mail = Message() with
        {
            Attachments =
            [
                MailAttachment.FromReference(
                    "a.csv",
                    "text/csv",
                    new("report.csv", "r1", "1", 1, new string('0', 64))
                ),
            ],
        };
        MailAttachmentException error =
            await Assert.ThrowsAsync<MailAttachmentException>(() =>
                transport.SubmitAsync("fixture", 5, mail)
            );
        Assert.Equal(MailAttachmentFailure.Missing, error.Failure);
        Assert.Equal((short)5, Assert.Single(source.Requests).DatabaseIndex);
    }

    [Fact]
    public void ATokenOfAnotherDatabaseIsRefused()
    {
        MailConnection connection = Connection(1);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        MailAccessToken Token(short? index) =>
            new(
                connection.Id,
                index,
                connection.Revision,
                MailTokenAudience.MicrosoftGraph,
                now.AddMinutes(5),
                "runtime-token-canary"
            );
        MailMessageComposer.RequireToken(
            Token(1),
            connection,
            MailTokenAudience.MicrosoftGraph,
            now
        );
        // The same connection id and revision in database 2 or in none.
        foreach (short? other in new short?[] { 2, null })
        {
            MailSubmissionException error =
                Assert.Throws<MailSubmissionException>(() =>
                    MailMessageComposer.RequireToken(
                        Token(other),
                        connection,
                        MailTokenAudience.MicrosoftGraph,
                        now
                    )
                );
            Assert.Equal(MailFailure.InvalidConfiguration, error.Failure);
        }
    }

    private static MailConnection Connection(short? index) =>
        new(
            "fixture",
            1,
            MailProvider.MicrosoftGraph,
            MailboxOwnership.Service,
            MailAuthentication.ApplicationOAuth,
            "mailbox@example.test",
            MailCapability.Send,
            ["sender@example.test"]
        )
        {
            DatabaseIndex = index,
        };

    private static OutgoingMail Message() =>
        new(
            "stable@example.test",
            "sender@example.test",
            ["recipient@example.test"],
            "Subject",
            "Body"
        );

    private sealed class RecordingSource : IMailAttachmentSource
    {
        public List<MailAttachmentRequest> Requests { get; } = [];

        public Task<Stream?> OpenAsync(
            MailAttachmentRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request);
            return Task.FromResult<Stream?>(null);
        }
    }

    private sealed class RecordingAdapter : IMailConnectionTransport
    {
        public MailConnection? Connection { get; private set; }

        public MailProvider Provider => MailProvider.MicrosoftGraph;

        public Task<MailSubmission> SubmitAsync(
            MailConnection connection,
            OutgoingMail message,
            CancellationToken cancellationToken = default
        )
        {
            Connection = connection;
            return Task.FromResult(
                new MailSubmission(message.MessageId, DateTimeOffset.UnixEpoch)
            );
        }
    }

    private sealed class IndexIgnoringAuthority(MailConnection connection)
        : IMailConnectionAuthority
    {
        public Task<MailConnection?> ResolveAsync(
            string connectionId,
            short? databaseIndex,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.FromResult<MailConnection?>(connection);

        public Task EnsureCurrentAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
