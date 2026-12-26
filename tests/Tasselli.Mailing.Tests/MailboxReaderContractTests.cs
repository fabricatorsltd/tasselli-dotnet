using System.Collections.Immutable;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

/// <summary>
/// The suite every mailbox reader passes, through the same IMailboxReader a
/// host uses. It asserts nothing about the order of messages, the number in a
/// page or repeats across pages, because one of the two kinds of server
/// promises none of them.
/// </summary>
public abstract class MailboxReaderContractTests : IAsyncLifetime
{
    private const int PageSize = 3;

    private static readonly DateTimeOffset Now = new(
        2026,
        12,
        1,
        10,
        30,
        0,
        TimeSpan.Zero
    );

    private MailboxReaderHarness _mailbox = null!;
    private MailboxTestAuthority _authority = null!;
    private ServiceProvider _services = null!;
    private IMailboxReader _reader = null!;
    private string _inbox = null!;
    private string _other = null!;

    public async Task InitializeAsync()
    {
        _mailbox = await CreateHarnessAsync();
        _inbox = await _mailbox.AddFolderAsync("Inbox");
        _other = await _mailbox.AddFolderAsync("Other");
        _authority = new(
            _mailbox.Connection with
            {
                Id = "fixture",
                Capabilities = MailCapability.Read | MailCapability.ListFolders,
                DatabaseIndex = 3,
                ReadableFolders = [_inbox],
            }
        );
        _services = new ServiceCollection()
            .AddSingleton<IMailConnectionAuthority>(_authority)
            .AddSingleton(_mailbox.CreateReader(_authority))
            .AddTasselliMailboxReader()
            .BuildServiceProvider();
        _reader = _services.GetRequiredService<IMailboxReader>();
    }

    public async Task DisposeAsync()
    {
        await _services.DisposeAsync();
        await _mailbox.VerifyUntouchedAsync();
        await _mailbox.DisposeAsync();
    }

    [Fact]
    public async Task ARoundGivesEveryMessageAndTheNextOnlyWhatCameAfter()
    {
        await DeliverAsync(8);
        List<MailboxReadPage> first = await RoundAsync(null);
        Assert.Equal(Ids(8), Found(first));
        // One message has one identity, and no two share one.
        Assert.Equal(
            8,
            first
                .SelectMany(page => page.Messages)
                .Select(message => message.Key.Identity)
                // As a database that ignores case compares them.
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count()
        );
        int listed = first.Sum(page => page.Messages.Length);
        Assert.Equal(_mailbox.Repeats, listed > 8);
        Assert.Equal(
            _mailbox.GivesEmptyPages,
            first.Exists(page => page.Messages.IsEmpty && page.HasMore)
        );

        await _mailbox.DeliverAsync(_inbox, new("late@example.test", Now));
        List<MailboxReadPage> second = await RoundAsync(first[^1].Next);
        Assert.Contains("late@example.test", Found(second));
        if (!_mailbox.Repeats)
        {
            Assert.Equal(["late@example.test"], Found(second));
        }
    }

    [Fact]
    public async Task AnEmptyFolderGivesAPositionThatFindsTheFirstMessage()
    {
        List<MailboxReadPage> empty = await RoundAsync(null);
        Assert.Empty(Found(empty));
        await DeliverAsync(1);
        Assert.Equal(Ids(1), Found(await RoundAsync(empty[^1].Next)));
    }

    [Fact]
    public async Task ABoundHoldsForTheWholeFirstRoundAndNoLonger()
    {
        DateTimeOffset bound = Now.AddDays(-1);
        for (int index = 0; index < 8; index++)
        {
            await _mailbox.DeliverAsync(
                _inbox,
                new($"old-{index}@example.test", bound.AddDays(-index - 5))
            );
            await _mailbox.DeliverAsync(
                _inbox,
                new($"{index}@example.test", bound.AddMinutes(index))
            );
        }
        // The same day as the bound, which a search by day would let in.
        await _mailbox.DeliverAsync(
            _inbox,
            new("near@example.test", bound.AddMinutes(-1))
        );
        await _mailbox.DeliverAsync(
            _other,
            new("moved@example.test", bound.AddYears(-1))
        );
        List<MailboxReadPage> first = await RoundAsync(null, bound);
        Assert.True(first.Count > 1);
        Assert.Equal(Ids(8), Found(first));

        await _mailbox.MoveAsync("moved@example.test", _inbox);
        Assert.Contains(
            "moved@example.test",
            Found(await RoundAsync(first[^1].Next))
        );
    }

    [Fact]
    public async Task ALostPositionIsReportedInAndAfterTheFirstRound()
    {
        await DeliverAsync(8);
        MailboxReadPage page = await ReadAsync(null, Now.AddYears(-1));
        Assert.True(page.HasMore);
        await _mailbox.LosePositionAsync(_inbox);
        AssertRestart(await ReadAsync(page.Next));

        List<MailboxReadPage> again = await RoundAsync(null);
        Assert.Equal(Ids(8), Found(again));
        await _mailbox.LosePositionAsync(_inbox);
        AssertRestart(await ReadAsync(again[^1].Next));
    }

    [Fact]
    public async Task EveryListedMessageOpensAsItself()
    {
        await DeliverAsync(8);
        foreach (MailboxMessage message in await ListAsync())
        {
            string id = message.InternetMessageId!;
            Assert.Equal(_authority.Connection.Provider, message.Key.Provider);
            Assert.Equal(_inbox, message.Key.FolderId);
            Assert.False(message.Unreadable);
            MailboxContent content = (await ContentAsync(message.Key))!;
            Assert.False(content.Incomplete);
            Assert.Contains(
                "Body of " + id,
                (content.Text ?? content.Html)!.Content,
                StringComparison.Ordinal
            );
            MailboxAttachment file = Assert.Single(content.Attachments);
            Assert.Equal(MailboxAttachmentKind.File, file.Kind);
            Assert.Equal(
                "File of " + id,
                await TextAsync(await AttachmentAsync(message.Key, file.Id))
            );
            Assert.Contains(
                id,
                await TextAsync(await OriginalAsync(message.Key)),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task ADownloadStopsPastItsMaximumAndNotAtIt()
    {
        await DeliverAsync(1);
        MailboxMessage message = Assert.Single(await ListAsync());
        MailboxContent content = (await ContentAsync(message.Key))!;
        string file = content.Attachments[0].Id;
        string text = await TextAsync(await AttachmentAsync(message.Key, file));
        Assert.Equal(
            text,
            await TextAsync(
                await AttachmentAsync(message.Key, file, text.Length)
            )
        );
        // A reader may see the size before the first byte or while it reads.
        await FailsAsync(MailFailure.MessageTooLarge, async () =>
            await TextAsync(
                await AttachmentAsync(message.Key, file, text.Length - 1)
            )
        );
        await FailsAsync(MailFailure.MessageTooLarge, async () =>
            await TextAsync(await OriginalAsync(message.Key, 1))
        );
    }

    [Fact]
    public async Task AMessageThatIsGoneOrMovedOutOfReachIsNull()
    {
        await DeliverAsync(2);
        ImmutableArray<MailboxMessage> messages = await ListAsync();
        MailboxMessage moved = messages.Single(message =>
            message.InternetMessageId == "0@example.test"
        );
        MailboxMessage gone = messages.Single(message =>
            message.InternetMessageId == "1@example.test"
        );
        string file = (await ContentAsync(moved.Key))!.Attachments[0].Id;
        Assert.Null(await AttachmentAsync(moved.Key, "9999"));

        await _mailbox.MoveAsync("0@example.test", _other);
        await _mailbox.DeleteAsync("1@example.test");
        foreach (MailboxItemKey key in new[] { moved.Key, gone.Key })
        {
            Assert.Null(await ContentAsync(key));
            Assert.Null(await AttachmentAsync(key, file));
            Assert.Null(await OriginalAsync(key));
        }

        // In a folder that may be read the key still opens it or finds
        // nothing, as the provider has it, and never another message.
        _authority.Connection = _authority.Connection with
        {
            ReadableFolders = [_inbox, _other],
        };
        MailboxContent? content = await ContentAsync(moved.Key);
        Assert.True(
            content is null
                || (content.Text ?? content.Html)!.Content.Contains(
                    "Body of 0@example.test",
                    StringComparison.Ordinal
                )
        );
    }

    [Fact]
    public async Task ACursorOfAnotherScopeIsRefused()
    {
        await DeliverAsync(1);
        _authority.Connection = _authority.Connection with
        {
            ReadableFolders = [_inbox, _other],
        };
        MailboxReadCursor cursor = (await ReadAsync(null)).Next!;
        int requests = _mailbox.Requests;
        MailProvider provider =
            cursor.Provider == MailProvider.Imap
                ? MailProvider.MicrosoftGraph
                : MailProvider.Imap;
        foreach (
            MailboxReadCursor foreign in new[]
            {
                cursor with
                {
                    ConnectionId = "another",
                },
                cursor with
                {
                    DatabaseIndex = 4,
                },
                cursor with
                {
                    DatabaseIndex = null,
                },
                cursor with
                {
                    Provider = provider,
                },
                cursor with
                {
                    MailboxId = "another@example.test",
                },
                cursor with
                {
                    FolderId = _other,
                },
                cursor with
                {
                    State = "damaged",
                },
            }
        )
        {
            await FailsAsync(MailFailure.InvalidConfiguration, () =>
                ReadAsync(foreign)
            );
        }
        Assert.Equal(requests, _mailbox.Requests);
    }

    [Fact]
    public async Task AKeyOfAnotherMailboxOrProviderIsRefused()
    {
        await DeliverAsync(1);
        MailboxItemKey key = (await ListAsync())[0].Key;
        int requests = _mailbox.Requests;
        foreach (
            MailboxItemKey foreign in new[]
            {
                key with
                {
                    MailboxId = "another@example.test",
                },
                key with
                {
                    Provider = MailProvider.Smtp,
                },
            }
        )
        {
            foreach (Func<Task> call in Openings(foreign))
            {
                await FailsAsync(MailFailure.InvalidConfiguration, call);
            }
        }
        Assert.Equal(requests, _mailbox.Requests);
    }

    [Fact]
    public async Task OnlyAFolderNamedByTheConnectionIsRead()
    {
        await DeliverAsync(1);
        MailboxItemKey key = (await ListAsync())[0].Key;
        string otherCase = string.Concat(
            _inbox.Select(letter =>
                char.IsUpper(letter)
                    ? char.ToLowerInvariant(letter)
                    : char.ToUpperInvariant(letter)
            )
        );
        int requests = _mailbox.Requests;
        foreach (
            ImmutableArray<string> folders in new ImmutableArray<string>[]
            {
                default,
                [],
                [_other],
                [otherCase],
                ["*"],
            }
        )
        {
            _authority.Connection = _authority.Connection with
            {
                ReadableFolders = folders,
            };
            await FailsAsync(MailFailure.AccessDenied, () => ReadAsync(null));
            foreach (Func<Task> call in Openings(key))
            {
                await FailsAsync(MailFailure.AccessDenied, call);
            }
        }
        Assert.Equal(requests, _mailbox.Requests);

        _authority.Connection = _authority.Connection with
        {
            ReadableFolders = [MailConnection.EveryFolder],
        };
        Assert.Equal(Ids(1), Found(await RoundAsync(null)));
        Assert.NotNull(await ContentAsync(key));
    }

    [Fact]
    public async Task FoldersAreListedWithTheIdsThatReadThem()
    {
        await DeliverAsync(1);
        ImmutableArray<MailboxFolder> folders = await FoldersAsync();
        Assert.Contains(folders, folder => folder.Id == _inbox);
        // Listing them does not make them readable.
        Assert.Contains(folders, folder => folder.Id == _other);
        await FailsAsync(MailFailure.AccessDenied, () =>
            _reader.ReadAsync(new("fixture", 3, _other))
        );
    }

    [Fact]
    public async Task ACapabilityRemovedBetweenTwoCallsStopsTheSecond()
    {
        await DeliverAsync(8);
        MailboxReadPage page = await ReadAsync(null);
        MailboxItemKey key = (await ListAsync())[0].Key;
        int requests = _mailbox.Requests;
        MailConnection connection = _authority.Connection;
        // Neither capability stands for the other.
        _authority.Connection = connection with
        {
            Capabilities = MailCapability.ListFolders | MailCapability.Send,
        };
        await FailsAsync(MailFailure.AccessDenied, () => ReadAsync(page.Next));
        foreach (Func<Task> call in Openings(key))
        {
            await FailsAsync(MailFailure.AccessDenied, call);
        }
        _authority.Connection = connection with
        {
            Capabilities = MailCapability.Read,
        };
        await FailsAsync(MailFailure.AccessDenied, FoldersAsync);
        Assert.Equal(requests, _mailbox.Requests);
    }

    [Fact]
    public async Task TheAuthorityIsAskedBeforeTheCredentialAndBeforeTheFirstRequest()
    {
        await DeliverAsync(1);
        MailboxItemKey key = (await ListAsync())[0].Key;
        foreach (
            Func<Task> call in (Func<Task>[])
                [FoldersAsync, () => ReadAsync(null), .. Openings(key)]
        )
        {
            int credentials = _authority.Credentials;
            int requests = _mailbox.Requests;
            _authority.Revoked = true;
            await FailsAsync(MailFailure.AccessDenied, call);
            Assert.Equal(credentials, _authority.Credentials);

            _authority.Revoked = false;
            _authority.OnCredential = () => _authority.Revoked = true;
            await FailsAsync(MailFailure.AccessDenied, call);
            Assert.Equal(credentials + 1, _authority.Credentials);
            Assert.Equal(requests, _mailbox.Requests);

            _authority.Revoked = false;
            _authority.OnCredential = null;
        }
    }

    [Fact]
    public async Task ACallCancelledByTheCallerIsNotAFailure()
    {
        using var stop = new CancellationTokenSource();
        _authority.OnCredential = stop.Cancel;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            _reader.ReadAsync(new("fixture", 3, _inbox), stop.Token)
        );
        Assert.Equal(0, _mailbox.Requests);
    }

    protected abstract Task<MailboxReaderHarness> CreateHarnessAsync();

    private static async Task FailsAsync(MailFailure failure, Func<Task> call)
    {
        MailboxReadException error =
            await Assert.ThrowsAsync<MailboxReadException>(call);
        Assert.Equal(failure, error.Failure);
    }

    private static string[] Ids(int count) =>
        [
            .. Enumerable
                .Range(0, count)
                .Select(index => $"{index}@example.test"),
        ];

    // Each message once, in the order of its id.
    private static string[] Found(IEnumerable<MailboxReadPage> pages) =>
        [
            .. pages
                .SelectMany(page => page.Messages)
                .Select(message => message.InternetMessageId!)
                .Distinct()
                .Order(StringComparer.Ordinal),
        ];

    private static async Task<string> TextAsync(MailboxDownload? download)
    {
        await using MailboxDownload file = Assert.IsType<MailboxDownload>(
            download
        );
        using var text = new StreamReader(file.Content, Encoding.UTF8);
        return await text.ReadToEndAsync();
    }

    private void AssertRestart(MailboxReadPage page)
    {
        Assert.Equal(_mailbox.LostPosition, page.Restart);
        Assert.Null(page.Next);
        Assert.False(page.HasMore);
        Assert.True(page.Messages.IsEmpty);
    }

    private async Task DeliverAsync(int count)
    {
        foreach (string id in Ids(count))
        {
            await _mailbox.DeliverAsync(
                _inbox,
                new(id, Now, "Body of " + id, "File of " + id)
            );
        }
    }

    // Pages until the round ends, with what holds for each of them.
    private async Task<List<MailboxReadPage>> RoundAsync(
        MailboxReadCursor? cursor,
        DateTimeOffset? since = null
    )
    {
        List<MailboxReadPage> pages = [];
        do
        {
            MailboxReadPage page = await ReadAsync(cursor, since);
            Assert.Null(page.Restart);
            Assert.Equal(
                page.Messages.Length,
                page.Messages.DistinctBy(message => message.Key.Identity)
                    .Count()
            );
            pages.Add(page);
            Assert.True(pages.Count < 100, "The round does not end.");
            cursor = Assert.IsType<MailboxReadCursor>(page.Next);
            since = null;
        } while (pages[^1].HasMore);
        return pages;
    }

    private async Task<ImmutableArray<MailboxMessage>> ListAsync() =>
        [
            .. (await RoundAsync(null))
                .SelectMany(page => page.Messages)
                .DistinctBy(message => message.Key.Identity),
        ];

    private Task<ImmutableArray<MailboxFolder>> FoldersAsync() =>
        _reader.ListFoldersAsync("fixture", 3);

    private Task<MailboxReadPage> ReadAsync(
        MailboxReadCursor? cursor,
        DateTimeOffset? since = null
    ) =>
        _reader.ReadAsync(
            new("fixture", 3, _inbox, cursor, PageSize)
            {
                ReceivedSince = since,
            }
        );

    private Task<MailboxContent?> ContentAsync(MailboxItemKey key) =>
        _reader.GetContentAsync("fixture", 3, key);

    private Task<MailboxDownload?> AttachmentAsync(
        MailboxItemKey key,
        string id,
        long maximumBytes = 10_000
    ) => _reader.OpenAttachmentAsync("fixture", 3, key, id, maximumBytes);

    private Task<MailboxDownload?> OriginalAsync(
        MailboxItemKey key,
        long maximumBytes = 100_000
    ) => _reader.OpenOriginalAsync("fixture", 3, key, maximumBytes);

    private Func<Task>[] Openings(MailboxItemKey key) =>
        [
            () => ContentAsync(key),
            () => AttachmentAsync(key, "1"),
            () => OriginalAsync(key),
        ];
}
