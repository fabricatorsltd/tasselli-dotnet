using System.Collections.Immutable;
using System.Globalization;
using System.Text;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

/// <summary>The suite against a reader with ascending ids and an epoch, the shape of IMAP.</summary>
public sealed class ImapShapedMailboxReaderTests : MailboxReaderContractTests
{
    protected override Task<MailboxReaderHarness> CreateHarnessAsync() =>
        Task.FromResult<MailboxReaderHarness>(new ImapShapedMailbox());
}

/// <summary>
/// The suite against a reader with the habits of Graph: repeats, no order,
/// empty pages with more to come, larger pages than asked for and ids that
/// differ only by case.
/// </summary>
public sealed class GraphShapedMailboxReaderTests : MailboxReaderContractTests
{
    protected override Task<MailboxReaderHarness> CreateHarnessAsync() =>
        Task.FromResult<MailboxReaderHarness>(new GraphShapedMailbox());
}

internal sealed class FakeMessage(TestMail mail, string folderId, string itemId)
{
    public TestMail Mail { get; } = mail;
    public string FolderId { get; set; } = folderId;
    public string ItemId { get; set; } = itemId;

    public string Original =>
        $"Message-ID: <{Mail.MessageId}>\r\nSubject: Subject\r\n\r\n{Mail.Text}\r\n";
}

// The server side of both fakes. The readers below apply no rule of the
// contract, so that the suite fails when the shared code loses one.
internal abstract class FakeMailbox : MailboxReaderHarness
{
    private int _requests;
    private int _open;

    public List<FakeMessage> Messages { get; } = [];
    public Dictionary<string, string> Folders { get; } = [];
    public override int Requests => _requests;
    public override int OpenConnections => _open;

    public void Request() => _requests++;

    public MailboxProviderItem<MailboxContent> Content(FakeMessage message) =>
        new(
            new(
                [new(null, "mailbox@example.test")],
                [],
                [],
                new(message.Mail.Text, false),
                null,
                [
                    new(
                        "1",
                        MailboxAttachmentKind.File,
                        "file.txt",
                        "text/plain",
                        // A size that lies.
                        1,
                        null,
                        false
                    ),
                ],
                false,
                new([], [], null, null, null, null),
                false
            ),
            message.FolderId
        );

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The download owns both and the caller disposes it."
    )]
    public MailboxProviderItem<MailboxDownload> Open(
        FakeMessage message,
        string text
    )
    {
        _open++;
        return new(
            new(
                new MemoryStream(Encoding.UTF8.GetBytes(text)),
                new OpenConnection(this)
            ),
            message.FolderId
        );
    }

    protected static MailConnection NewConnection(MailProvider provider) =>
        new(
            "fixture",
            1,
            provider,
            MailboxOwnership.Service,
            MailAuthentication.ApplicationOAuth,
            "mailbox@example.test",
            MailCapability.None,
            []
        );

    protected override Task<string> SnapshotAsync() =>
        Task.FromResult(
            string.Join(
                '\n',
                Messages.Select(message =>
                    message.ItemId + message.FolderId + message.Mail
                )
            )
        );

    protected override Task DeleteCoreAsync(string messageId)
    {
        Messages.Remove(Find(messageId));
        return Task.CompletedTask;
    }

    protected FakeMessage Find(string messageId) =>
        Messages.Single(message => message.Mail.MessageId == messageId);

    private sealed class OpenConnection(FakeMailbox mailbox) : IAsyncDisposable
    {
        public ValueTask DisposeAsync()
        {
            mailbox._open--;
            return ValueTask.CompletedTask;
        }
    }
}

internal sealed class ImapShapedMailbox : FakeMailbox
{
    private int _lastUid;

    public int Epoch { get; private set; } = 7;

    // The last UID ever given in each folder.
    public Dictionary<string, int> LastUid { get; } = [];

    public override MailConnection Connection { get; } =
        NewConnection(MailProvider.Imap);
    public override MailboxRestart LostPosition =>
        MailboxRestart.FolderReplaced;

    public override IMailboxProviderReader CreateReader(
        MailboxTestAuthority authority
    ) => new Reader(this, authority);

    protected override Task<string> AddFolderCoreAsync(string name)
    {
        Folders[name] = name;
        LastUid[name] = 0;
        return Task.FromResult(name);
    }

    protected override Task DeliverCoreAsync(string folderId, TestMail mail)
    {
        Messages.Add(new(mail, folderId, NextUid(folderId)));
        return Task.CompletedTask;
    }

    protected override Task MoveCoreAsync(string messageId, string folderId)
    {
        FakeMessage message = Find(messageId);
        message.FolderId = folderId;
        message.ItemId = NextUid(folderId);
        return Task.CompletedTask;
    }

    protected override Task LosePositionCoreAsync(string folderId)
    {
        Epoch++;
        return Task.CompletedTask;
    }

    private string NextUid(string folderId)
    {
        LastUid[folderId] = ++_lastUid;
        return Text(_lastUid);
    }

    private static string Text(int value) =>
        value.ToString(CultureInfo.InvariantCulture);

    private static int Number(string value) =>
        int.Parse(value, CultureInfo.InvariantCulture);

    private sealed class Reader(
        ImapShapedMailbox mailbox,
        MailboxTestAuthority authority
    ) : IMailboxProviderReader
    {
        public MailProvider Provider => MailProvider.Imap;

        public async Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.ListFolders,
                cancellationToken
            );
            return
            [
                .. mailbox.Folders.Select(folder => new MailboxFolder(
                    folder.Key,
                    folder.Value
                )),
            ];
        }

        // The state is the epoch, the highest UID done and the last of the
        // round.
        public async Task<MailboxProviderPage> ReadAsync(
            MailConnection connection,
            MailboxProviderRequest request,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.Read,
                cancellationToken
            );
            int done = 0;
            int last = 0;
            if (request.State?.Split('/') is { } state)
            {
                if (Number(state[0]) != mailbox.Epoch)
                {
                    return new([], null, false)
                    {
                        Restart = MailboxRestart.FolderReplaced,
                    };
                }
                done = Number(state[1]);
                last = Number(state[2]);
            }
            if (done == last)
            {
                last = mailbox.LastUid[request.FolderId];
            }
            // The search of the server knows days only.
            DateTimeOffset? day = request.ReceivedSince?.AddDays(-2);
            FakeMessage[] rest =
            [
                .. mailbox
                    .Messages.Where(message =>
                        message.FolderId == request.FolderId
                        && Number(message.ItemId) > done
                        && Number(message.ItemId) <= last
                        && (
                            day is null
                            || message.Mail.ReceivedAt.Date >= day.Value.Date
                        )
                    )
                    .OrderBy(message => Number(message.ItemId)),
            ];
            FakeMessage[] page = [.. rest.Take(request.PageSize)];
            bool more = rest.Length > page.Length;
            done = more ? Number(page[^1].ItemId) : last;
            return new(
                [
                    .. page.Select(message => new MailboxMessage(
                        new(
                            Provider,
                            connection.MailboxId,
                            request.FolderId,
                            message.ItemId,
                            Text(mailbox.Epoch),
                            "account"
                        ),
                        message.Mail.MessageId,
                        "Subject",
                        null,
                        message.Mail.ReceivedAt,
                        null,
                        false
                    )),
                ],
                $"{mailbox.Epoch}/{done}/{last}",
                more
            );
        }

        public async Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
            MailConnection connection,
            MailboxItemKey key,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
                ? mailbox.Content(message)
                : null;

        public async Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
            MailConnection connection,
            MailboxItemKey key,
            string attachmentId,
            long maximumBytes,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
            && attachmentId == "1"
                ? mailbox.Open(message, message.Mail.Attachment)
                : null;

        public async Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
            MailConnection connection,
            MailboxItemKey key,
            long maximumBytes,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
                ? mailbox.Open(message, message.Original)
                : null;

        private async Task<FakeMessage?> FindAsync(
            MailConnection connection,
            MailboxItemKey key,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.Read,
                cancellationToken
            );
            return key.Epoch == Text(mailbox.Epoch)
                ? mailbox.Messages.Find(message =>
                    message.FolderId == key.FolderId
                    && message.ItemId == key.ItemId
                )
                : null;
        }

        // A password, as the settings source of a host would give it.
        private async Task ConnectAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        )
        {
            await MailboxAccess.AuthorizeAsync(
                authority,
                connection,
                Provider,
                capability,
                _ =>
                {
                    authority.TakeCredential();
                    return Task.FromResult(true);
                },
                cancellationToken
            );
            mailbox.Request();
        }
    }
}

internal sealed class GraphShapedMailbox : FakeMailbox
{
    private int _created;

    public int Generation { get; private set; } = 1;

    // The messages that arrived in each folder, by any way.
    public Dictionary<string, List<FakeMessage>> Arrivals { get; } = [];

    public override MailConnection Connection { get; } =
        NewConnection(MailProvider.MicrosoftGraph);
    public override MailboxRestart LostPosition => MailboxRestart.CursorExpired;
    public override bool Repeats => true;
    public override bool GivesEmptyPages => true;

    public override IMailboxProviderReader CreateReader(
        MailboxTestAuthority authority
    ) => new Reader(this, authority);

    protected override Task<string> AddFolderCoreAsync(string name)
    {
        string id = "AAMkFolder" + name + "=";
        Folders[id] = name;
        Arrivals[id] = [];
        return Task.FromResult(id);
    }

    protected override Task DeliverCoreAsync(string folderId, TestMail mail)
    {
        // Two messages in a row have ids that differ only by case.
        int pair = _created / 2;
        string id =
            _created++ % 2 == 0 ? $"AAMkItem{pair}=" : $"aamkITEM{pair}=";
        var message = new FakeMessage(mail, folderId, id);
        Messages.Add(message);
        Arrivals[folderId].Add(message);
        return Task.CompletedTask;
    }

    protected override Task MoveCoreAsync(string messageId, string folderId)
    {
        FakeMessage message = Find(messageId);
        message.FolderId = folderId;
        Arrivals[folderId].Add(message);
        return Task.CompletedTask;
    }

    protected override Task LosePositionCoreAsync(string folderId)
    {
        Generation++;
        return Task.CompletedTask;
    }

    private sealed class Reader(
        GraphShapedMailbox mailbox,
        MailboxTestAuthority authority
    ) : IMailboxProviderReader
    {
        public MailProvider Provider => MailProvider.MicrosoftGraph;

        public async Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.ListFolders,
                cancellationToken
            );
            return
            [
                .. mailbox.Folders.Select(folder => new MailboxFolder(
                    folder.Key,
                    folder.Value
                )),
            ];
        }

        // The state is the generation, the arrivals done and whether the
        // empty page of this round was given.
        public async Task<MailboxProviderPage> ReadAsync(
            MailConnection connection,
            MailboxProviderRequest request,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.Read,
                cancellationToken
            );
            string[] state = request.State?.Split('.')
                ?? [$"{mailbox.Generation}", "0", "new"];
            if (state[0] != $"{mailbox.Generation}")
            {
                return new([], null, false)
                {
                    Restart = MailboxRestart.CursorExpired,
                };
            }
            int done = int.Parse(state[1], CultureInfo.InvariantCulture);
            if (state[2] == "new")
            {
                return new([], $"{mailbox.Generation}.{done}.open", true);
            }
            List<FakeMessage> arrivals = mailbox.Arrivals[request.FolderId];
            // One more than asked for, the last of the page before again, one
            // message twice, and the newest first. The bound is not applied.
            FakeMessage[] page =
            [
                .. arrivals
                    .Skip(done)
                    .Take(request.PageSize + 1)
                    .Concat(arrivals.Take(done).TakeLast(1))
                    .Where(message => message.FolderId == request.FolderId)
                    .Reverse(),
            ];
            done = Math.Min(done + request.PageSize + 1, arrivals.Count);
            bool more = done < arrivals.Count;
            return new(
                [
                    .. page.Concat(page.Take(1))
                        .Select(message => new MailboxMessage(
                            new(
                                Provider,
                                connection.MailboxId,
                                request.FolderId,
                                message.ItemId,
                                null,
                                null
                            ),
                            $"<{message.Mail.MessageId}>",
                            "Subject",
                            null,
                            message.Mail.ReceivedAt,
                            false,
                            false
                        )),
                ],
                $"{mailbox.Generation}.{done}.{(more ? "open" : "new")}",
                more
            );
        }

        public async Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
            MailConnection connection,
            MailboxItemKey key,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
                ? mailbox.Content(message)
                : null;

        public async Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
            MailConnection connection,
            MailboxItemKey key,
            string attachmentId,
            long maximumBytes,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
            && attachmentId == "1"
                ? mailbox.Open(message, message.Mail.Attachment)
                : null;

        public async Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
            MailConnection connection,
            MailboxItemKey key,
            long maximumBytes,
            CancellationToken cancellationToken
        ) =>
            await FindAsync(connection, key, cancellationToken) is { } message
                ? mailbox.Open(message, message.Original)
                : null;

        // The id opens a message in any folder of the mailbox.
        private async Task<FakeMessage?> FindAsync(
            MailConnection connection,
            MailboxItemKey key,
            CancellationToken cancellationToken
        )
        {
            await ConnectAsync(
                connection,
                MailCapability.Read,
                cancellationToken
            );
            return mailbox.Messages.Find(message =>
                message.ItemId == key.ItemId
            );
        }

        private async Task ConnectAsync(
            MailConnection connection,
            MailCapability capability,
            CancellationToken cancellationToken
        )
        {
            await MailboxAccess.AuthorizeAsync(
                authority,
                connection,
                Provider,
                capability,
                token =>
                    authority.GetAsync(
                        connection,
                        MailTokenAudience.MicrosoftGraph,
                        token
                    ),
                cancellationToken
            );
            mailbox.Request();
        }
    }
}
