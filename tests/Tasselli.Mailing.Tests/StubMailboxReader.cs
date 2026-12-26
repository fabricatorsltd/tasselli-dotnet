using System.Collections.Immutable;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

/// <summary>A provider reader that answers what a test says, right or wrong.</summary>
internal sealed class StubMailboxReader : IMailboxProviderReader
{
    public static readonly MailboxItemKey Key = new(
        MailProvider.Imap,
        "mailbox@example.test",
        "INBOX",
        "1",
        "7",
        "account"
    );

    public MailProvider Provider { get; init; } = MailProvider.Imap;
    public List<MailboxProviderRequest> Requests { get; } = [];
    public Func<
        MailboxProviderRequest,
        CancellationToken,
        Task<MailboxProviderPage>
    > Page { get; set; } =
        (_, _) =>
            Task.FromResult(new MailboxProviderPage([], "position", false));
    public ImmutableArray<MailboxFolder> Folders { get; set; } = [];
    public MailboxContent? Content { get; set; }
    public string CurrentFolder { get; set; } = "INBOX";
    public Func<MailboxDownload>? Download { get; set; }

    public static MailConnection Connection() =>
        new(
            "fixture",
            1,
            MailProvider.Imap,
            MailboxOwnership.Service,
            MailAuthentication.Password,
            "mailbox@example.test",
            MailCapability.Read | MailCapability.ListFolders,
            []
        )
        {
            ReadableFolders = ["INBOX"],
        };

    public ConnectedMailboxReader Reader(
        IMailConnectionAuthority? authority = null,
        MailboxTimeouts? timeouts = null,
        TimeProvider? clock = null
    ) =>
        new(
            authority ?? new MailboxTestAuthority(Connection()),
            [this],
            clock ?? TimeProvider.System
        )
        {
            Timeouts = timeouts ?? MailboxTimeouts.Default,
        };

    public Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
        MailConnection connection,
        CancellationToken cancellationToken
    ) => Task.FromResult(Folders);

    public Task<MailboxProviderPage> ReadAsync(
        MailConnection connection,
        MailboxProviderRequest request,
        CancellationToken cancellationToken
    )
    {
        Requests.Add(request);
        return Page(request, cancellationToken);
    }

    public Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
        MailConnection connection,
        MailboxItemKey key,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            Content is null
                ? null
                : new MailboxProviderItem<MailboxContent>(
                    Content,
                    CurrentFolder
                )
        );

    public Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
        MailConnection connection,
        MailboxItemKey key,
        string attachmentId,
        long maximumBytes,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            Download is null
                ? null
                : new MailboxProviderItem<MailboxDownload>(
                    Download(),
                    CurrentFolder
                )
        );

    public Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
        MailConnection connection,
        MailboxItemKey key,
        long maximumBytes,
        CancellationToken cancellationToken
    ) => OpenAttachmentAsync(connection, key, "", 0, cancellationToken);
}
