using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Mailing;

namespace Tasselli.Integrations.Tests;

// The job of the mailbox reading guide, over the real facade.
public sealed class MailboxImportSampleTests : IAsyncLifetime, IDisposable
{
    private const string MailboxId = "mailbox@example.test";

    private readonly SqliteConnection _sqlite = new("Data Source=:memory:");
    private readonly ManualClock _clock = new();
    private readonly ScriptedReader _server = new();
    private ServiceProvider _services = null!;
    private int _folder;

    private MailboxTestAuthority Authority { get; } =
        new(
            new(
                "fixture",
                1,
                MailProvider.Imap,
                MailboxOwnership.Service,
                MailAuthentication.Password,
                MailboxId,
                MailCapability.Read,
                []
            )
            {
                ReadableFolders = ["INBOX"],
            }
        );

    public async Task InitializeAsync()
    {
        await _sqlite.OpenAsync();
        var services = new ServiceCollection();
        services.AddDbContextFactory<MailboxImportContext>(options =>
            options.UseSqlite(_sqlite)
        );
        services.AddSingleton<IMailConnectionAuthority>(Authority);
        services.AddSingleton<IMailboxProviderReader>(_server);
        services.AddSingleton<TimeProvider>(_clock);
        services.AddTasselliMailboxReader();
        services.AddScoped<MailboxImportJob>();
        _services = services.BuildServiceProvider();
        await using MailboxImportContext database = Database();
        await database.Database.EnsureCreatedAsync();
        var folder = new ImportedFolder
        {
            ConnectionId = "fixture",
            FolderId = "INBOX",
            ReceivedSince = _clock.Now.AddDays(-30),
        };
        database.Folders.Add(folder);
        await database.SaveChangesAsync();
        _folder = folder.Id;
    }

    public async Task DisposeAsync()
    {
        await _services.DisposeAsync();
    }

    public void Dispose() => _sqlite.Dispose();

    [Fact]
    public async Task ImportsOnceOverEmptyPagesAndRepeats()
    {
        _server.Pages.Enqueue(Page("a", true));
        _server.Pages.Enqueue(Page("b", true, "1"));
        _server.Pages.Enqueue(Page("c", false, "1", "2"));

        Assert.Null(await RunAsync());

        Assert.Equal(["1", "2"], await ItemsAsync());
        Assert.Equal(["1", "2"], _server.Opened);
        Assert.Equal(
            [null, "a", "b"],
            _server.Requests.Select(request => request.State)
        );
        ImportedFolder folder = await FolderAsync();
        Assert.Equal(_clock.Now, folder.CompletedRoundStartedAt);
        Assert.Null(folder.RoundStartedAt);
        await using MailboxImportContext database = Database();
        Assert.Equal(
            TimeSpan.Zero,
            (await database.Messages.FirstAsync()).ReceivedAt!.Value.Offset
        );
    }

    [Fact]
    public async Task AFailureSavesNothingOfThePageAndAsksForAWait()
    {
        _server.Pages.Enqueue(Page("a", false, "1", "2"));
        _server.Content = item =>
            item == "2"
                ? throw new MailboxReadException(
                    MailFailure.Throttled,
                    TimeSpan.FromMinutes(7)
                )
                : Content();

        Assert.Equal(TimeSpan.FromMinutes(7), await RunAsync());

        Assert.Empty(await ItemsAsync());
        Assert.Null((await FolderAsync()).Cursor);
    }

    [Fact]
    public async Task ARefusedSignInStopsUntilAPersonLooks()
    {
        _server.Pages.Enqueue(Page("a", false, "1"));
        _server.Content = _ =>
            throw new MailboxReadException(MailFailure.AuthenticationRequired);

        Assert.Null(await RunAsync());
        Assert.Null(await RunAsync());

        Assert.Equal(
            MailFailure.AuthenticationRequired,
            (await FolderAsync()).Failure
        );
        Assert.Single(_server.Requests);
    }

    [Fact]
    public async Task AMessageThatIsGoneIsSkipped()
    {
        _server.Pages.Enqueue(Page("a", false, "1", "2"));
        _server.Content = item => item == "1" ? null : Content();

        await RunAsync();

        Assert.Equal(["2"], await ItemsAsync());
        Assert.NotNull((await FolderAsync()).Cursor);
    }

    [Fact]
    public async Task AnUnreadableAndIncompleteMessageIsStoredAndReadAgain()
    {
        _server.Pages.Enqueue(
            Page("a", false, "1") with
            {
                Messages = [Mail("1", unreadable: true)],
            }
        );
        _server.Content = _ => Content(incomplete: true);
        await RunAsync();
        ImportedMessage first = await MessageAsync();
        Assert.True(first.Unreadable);
        Assert.True(first.Incomplete);
        Assert.Equal(2, first.AttemptsLeft);

        _server.Pages.Enqueue(Page("b", false));
        _server.Content = _ => Content("whole");
        await RunAsync();

        ImportedMessage second = await MessageAsync();
        Assert.False(second.Incomplete);
        Assert.Equal(0, second.AttemptsLeft);
        Assert.Contains("whole", second.Content, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AMessageThatStaysIncompleteIsGivenUp()
    {
        _server.Content = _ => Content(incomplete: true);
        for (int run = 0; run < 5; run++)
        {
            _server.Pages.Enqueue(Page("a", false, "1"));
            await RunAsync();
        }

        Assert.Equal(0, (await MessageAsync()).AttemptsLeft);
        // Once to import it and three times again.
        Assert.Equal(4, _server.Opened.Count);
    }

    [Fact]
    public async Task ANumberedAgainFolderIsReadFromTheLastCompletedRound()
    {
        _server.Pages.Enqueue(Page("a", false, "1"));
        await RunAsync();
        DateTimeOffset completed = _clock.Now;
        _clock.Advance(TimeSpan.FromDays(3));
        _server.Pages.Enqueue(Restart(MailboxRestart.FolderReplaced));
        _server.Pages.Enqueue(Page("b", false));

        await RunAsync();

        Assert.Null(_server.Requests[^1].State);
        Assert.Equal(completed.AddDays(-1), _server.Requests[^1].ReceivedSince);
    }

    [Fact]
    public async Task AnExpiredPositionIsReadAgainWithoutABound()
    {
        _server.Pages.Enqueue(Page("a", false));
        await RunAsync();
        _server.Pages.Enqueue(Restart(MailboxRestart.CursorExpired));
        _server.Pages.Enqueue(Page("b", false));

        await RunAsync();

        Assert.Null(_server.Requests[^1].State);
        Assert.Null(_server.Requests[^1].ReceivedSince);
    }

    [Fact]
    public async Task AnotherAccountWaitsForAPerson()
    {
        _server.Pages.Enqueue(Page("a", false, "1"));
        _server.Content = _ => Content(incomplete: true);
        await RunAsync();
        _server.Pages.Enqueue(Restart(MailboxRestart.AccountChanged));

        await RunAsync();
        await RunAsync();

        ImportedFolder folder = await FolderAsync();
        Assert.Equal(MailboxRestart.AccountChanged, folder.Stopped);
        Assert.Null(folder.Cursor);
        Assert.Null(folder.ReceivedSince);
        Assert.Equal(0, (await MessageAsync()).AttemptsLeft);
        Assert.Equal(2, _server.Requests.Count);
    }

    [Fact]
    public async Task ARunThatIsOvertakenStoresNothing()
    {
        _server.Pages.Enqueue(Page("a", false, "1"));
        _server.Content = _ =>
        {
            // Another run saves while this one is reading.
            using MailboxImportContext other = Database();
            other.Folders.Single().Version++;
            other.SaveChanges();
            return Content();
        };

        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(RunAsync);

        Assert.Empty(await ItemsAsync());
        Assert.Null((await FolderAsync()).Cursor);
    }

    [Fact]
    public async Task TheRegistrationOfTheSampleResolvesItsJob()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(
            new ConfigurationBuilder().Build()
        );
        services.AddSingleton<IMailConnectionAuthority>(Authority);
        services.AddDbContextFactory<MailboxImportContext>(options =>
            options.UseSqlite(_sqlite)
        );
        services.AddSingleton(TimeProvider.System);
        services.AddMailboxImport();
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions { ValidateScopes = true }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        Assert.NotNull(
            scope.ServiceProvider.GetRequiredService<MailboxImportJob>()
        );
    }

    private static MailboxMessage Mail(string item, bool unreadable = false) =>
        new(
            new(MailProvider.Imap, MailboxId, "INBOX", item, "7", "account"),
            null,
            null,
            null,
            new DateTimeOffset(2026, 11, 18, 14, 0, 0, TimeSpan.FromHours(2)),
            null,
            unreadable
        );

    private static MailboxProviderPage Page(
        string state,
        bool hasMore,
        params string[] items
    ) => new([.. items.Select(item => Mail(item))], state, hasMore);

    private static MailboxProviderPage Restart(MailboxRestart reason) =>
        new([], null, false) { Restart = reason };

    private static MailboxContent Content(
        string text = "text",
        bool incomplete = false
    ) =>
        new(
            [],
            [],
            [],
            new(text, false),
            null,
            [],
            false,
            new([], [], null, null, null, null),
            incomplete
        );

    private MailboxImportContext Database() =>
        _services
            .GetRequiredService<IDbContextFactory<MailboxImportContext>>()
            .CreateDbContext();

    private async Task<TimeSpan?> RunAsync()
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<MailboxImportJob>()
            .RunAsync(_folder);
    }

    private async Task<ImportedFolder> FolderAsync()
    {
        await using MailboxImportContext database = Database();
        return await database.Folders.SingleAsync();
    }

    private async Task<ImportedMessage> MessageAsync()
    {
        await using MailboxImportContext database = Database();
        return await database.Messages.SingleAsync();
    }

    private async Task<string[]> ItemsAsync()
    {
        await using MailboxImportContext database = Database();
        return
        [
            .. (
                await database.Messages.OrderBy(row => row.Id).ToListAsync()
            ).Select(row =>
                JsonSerializer.Deserialize<MailboxItemKey>(row.Key)!.ItemId
            ),
        ];
    }

    private sealed class ScriptedReader : IMailboxProviderReader
    {
        public Queue<MailboxProviderPage> Pages { get; } = new();
        public List<MailboxProviderRequest> Requests { get; } = [];
        public List<string> Opened { get; } = [];
        public Func<string, MailboxContent?> Content { get; set; } =
            _ => MailboxImportSampleTests.Content();

        public MailProvider Provider => MailProvider.Imap;

        public Task<ImmutableArray<MailboxFolder>> ListFoldersAsync(
            MailConnection connection,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<MailboxProviderPage> ReadAsync(
            MailConnection connection,
            MailboxProviderRequest request,
            CancellationToken cancellationToken
        )
        {
            Requests.Add(request);
            return Task.FromResult(Pages.Dequeue());
        }

        public Task<MailboxProviderItem<MailboxContent>?> GetContentAsync(
            MailConnection connection,
            MailboxItemKey key,
            CancellationToken cancellationToken
        )
        {
            Opened.Add(key.ItemId);
            MailboxContent? content = Content(key.ItemId);
            return Task.FromResult(
                content is null
                    ? null
                    : new MailboxProviderItem<MailboxContent>(
                        content,
                        key.FolderId
                    )
            );
        }

        public Task<MailboxProviderItem<MailboxDownload>?> OpenAttachmentAsync(
            MailConnection connection,
            MailboxItemKey key,
            string attachmentId,
            long maximumBytes,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<MailboxProviderItem<MailboxDownload>?> OpenOriginalAsync(
            MailConnection connection,
            MailboxItemKey key,
            long maximumBytes,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
