using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookReceiptStoreTests
{
    private static readonly TimeSpan Lease = TimeSpan.FromMinutes(5);

    [Fact]
    public Task AClaimCompletesAndADuplicateIsProcessed() =>
        CompleteAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAClaimCompletesAndADuplicateIsProcessed() =>
        CompleteAsync(true);

    [Fact]
    public Task ALiveLeaseIsInProgressAndAReleaseRunsAgain() =>
        ReleaseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerALiveLeaseIsInProgressAndAReleaseRunsAgain() =>
        ReleaseAsync(true);

    [Fact]
    public Task AnEndedLeaseIsReclaimedAndTheLateCompleteChangesNothing() =>
        ReclaimAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAnEndedLeaseIsReclaimedAndTheLateCompleteChangesNothing() =>
        ReclaimAsync(true);

    [Fact]
    public Task AReceiptPastItsWindowIsClaimedAgain() => WindowAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerAReceiptPastItsWindowIsClaimedAgain() =>
        WindowAsync(true);

    [Fact]
    public Task PartitionsReceiversAndCaseKeepReceiptsApart() =>
        ApartAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerPartitionsReceiversAndCaseKeepReceiptsApart() =>
        ApartAsync(true);

    [Fact]
    public Task ConcurrentClaimsGiveOneLease() => ConcurrentAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerConcurrentClaimsGiveOneLease() => ConcurrentAsync(true);

    [Fact]
    public Task ThePurgeRemovesExpiredRowsOnly() => PurgeAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerThePurgeRemovesExpiredRowsOnly() => PurgeAsync(true);

    [Fact]
    public Task TheLongestKeyFits() => LongestAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ServerTheLongestKeyFits() => LongestAsync(true);

    [Fact]
    public async Task TheMemoryStoreFollowsTheSameRules()
    {
        var clock = new TestClock(WebhookStoreFixture.Start);
        var store = new MemoryWebhookReceiptStore(clock);
        WebhookReceiptKey key = Key("evt_1");
        WebhookReceiptClaim first = await store.ClaimAsync(key, Lease, default);
        Assert.Equal(WebhookReceiptOutcome.Claimed, first.Outcome);
        Assert.Same(
            WebhookReceiptClaim.InProgress,
            await store.ClaimAsync(key, Lease, default)
        );
        clock.Advance(Lease + TimeSpan.FromSeconds(1));
        WebhookReceiptClaim second = await store.ClaimAsync(
            key,
            Lease,
            default
        );
        Assert.Equal(WebhookReceiptOutcome.Claimed, second.Outcome);
        await store.CompleteAsync(
            key,
            first.LeaseToken,
            clock.GetUtcNow().AddHours(1),
            default
        );
        Assert.Same(
            WebhookReceiptClaim.InProgress,
            await store.ClaimAsync(key, Lease, default)
        );
        await store.CompleteAsync(
            key,
            second.LeaseToken,
            clock.GetUtcNow().AddHours(1),
            default
        );
        Assert.Same(
            WebhookReceiptClaim.Processed,
            await store.ClaimAsync(key, Lease, default)
        );
        await store.ReleaseAsync(key, second.LeaseToken, default);
        Assert.Same(
            WebhookReceiptClaim.Processed,
            await store.ClaimAsync(key, Lease, default)
        );
        clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(
            WebhookReceiptOutcome.Claimed,
            (await store.ClaimAsync(key, Lease, default)).Outcome
        );
        Assert.Equal(
            WebhookReceiptOutcome.Claimed,
            (
                await store.ClaimAsync(
                    key with
                    {
                        Partition = "b",
                    },
                    Lease,
                    default
                )
            ).Outcome
        );
    }

    [Fact]
    public async Task AnInvalidKeyIsRefused()
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(false);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Store.ClaimAsync(
                new WebhookReceiptKey("Billing", "", "evt"),
                Lease,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Store.ClaimAsync(
                new WebhookReceiptKey("billing", "a b", "evt"),
                Lease,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            fixture.Store.ClaimAsync(
                new WebhookReceiptKey("billing", "", new string('x', 257)),
                Lease,
                default
            )
        );
        Assert.Equal("[webhook receipt key]", Key("evt").ToString());
    }

    [Fact]
    public async Task OutboundTablesAloneMapNoReceipts()
    {
        await using WebhookStoreFixture fixture =
            await WebhookStoreFixture.CreateAsync();
        await using WebhookStoreFixture.WebhookContext context = fixture.Open();
        Assert.Null(context.Model.FindEntityType(typeof(WebhookReceiptRecord)));
        await using WebhookReceiptFixture receipts =
            await WebhookReceiptFixture.CreateAsync(false);
        await using WebhookReceiptFixture.ReceiptContext own = receipts.Open();
        Assert.Equal(
            "webhook_receipts",
            own.Model.FindEntityType(typeof(WebhookReceiptRecord))!
                .GetTableName()
        );
        Assert.Null(own.Model.FindEntityType(typeof(WebhookMessageRecord)));
    }

    [Fact]
    public void TheReceiptTableHasAnAsciiKeyAndNoFilterCheckOrForeignKey()
    {
        using var context = new WebhookReceiptFixture.ReceiptContext(
            new DbContextOptionsBuilder<WebhookReceiptFixture.ReceiptContext>()
                .UseSqlServer("Server=unused;Database=unused")
                .Options
        );
        IEntityType type = Assert.Single(
            context.GetService<IDesignTimeModel>().Model.GetEntityTypes()
        );
        Assert.Equal("webhook_receipts", type.GetTableName());
        Assert.Empty(type.GetCheckConstraints());
        Assert.Empty(type.GetForeignKeys());
        Assert.All(type.GetIndexes(), index => Assert.Null(index.GetFilter()));
        IProperty key = Assert.Single(type.FindPrimaryKey()!.Properties);
        Assert.Equal(nameof(WebhookReceiptRecord.KeyHash), key.Name);
        Assert.Equal(64, key.GetMaxLength());
        Assert.False(key.IsUnicode());
        Assert.Single(type.GetIndexes(), index =>
            index.Properties.Single().Name
            == nameof(WebhookReceiptRecord.ExpiresUtcTicks)
        );
        string script = context.Database.GenerateCreateScript();
        Assert.Contains(
            "[KeyHash] varchar(64) NOT NULL",
            script,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("WHERE", script, StringComparison.Ordinal);
        Assert.DoesNotContain("FOREIGN KEY", script, StringComparison.Ordinal);
        Assert.DoesNotContain("nvarchar", script, StringComparison.Ordinal);
    }

    private static WebhookReceiptKey Key(
        string id,
        string partition = "",
        string receiver = "billing"
    ) => new(receiver, partition, id);

    private static async Task CompleteAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = Key("evt_1");
        WebhookReceiptClaim claim = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        Assert.Equal(WebhookReceiptOutcome.Claimed, claim.Outcome);
        Assert.NotEqual(Guid.Empty, claim.LeaseToken);
        WebhookReceiptRecord row = await fixture.RowAsync();
        Assert.Equal(WebhookReceiptState.Processing, row.State);
        Assert.Equal("billing", row.Receiver);
        Assert.Equal("", row.Partition);
        Assert.Equal("evt_1", row.ReceiptId);
        Assert.Equal(
            (fixture.Clock.GetUtcNow() + Lease).UtcTicks,
            row.LeaseExpiresUtcTicks
        );
        await fixture.Store.CompleteAsync(
            key,
            claim.LeaseToken,
            fixture.Clock.GetUtcNow().AddHours(24),
            default
        );
        row = await fixture.RowAsync();
        Assert.Equal(WebhookReceiptState.Processed, row.State);
        Assert.Equal(
            fixture.Clock.GetUtcNow().AddHours(24).UtcTicks,
            row.ExpiresUtcTicks
        );
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Same(
            WebhookReceiptClaim.Processed,
            await fixture.Store.ClaimAsync(key, Lease, default)
        );
        // A release with the old token leaves a processed receipt.
        await fixture.Store.ReleaseAsync(key, claim.LeaseToken, default);
        Assert.Equal(1, await fixture.CountAsync());
    }

    private static async Task ReleaseAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = Key("evt_1");
        WebhookReceiptClaim claim = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        fixture.Clock.Advance(Lease - TimeSpan.FromSeconds(1));
        Assert.Same(
            WebhookReceiptClaim.InProgress,
            await fixture.Store.ClaimAsync(key, Lease, default)
        );
        await fixture.Store.ReleaseAsync(key, Guid.NewGuid(), default);
        Assert.Equal(1, await fixture.CountAsync());
        await fixture.Store.ReleaseAsync(key, claim.LeaseToken, default);
        Assert.Equal(0, await fixture.CountAsync());
        Assert.Equal(
            WebhookReceiptOutcome.Claimed,
            (await fixture.Store.ClaimAsync(key, Lease, default)).Outcome
        );
    }

    private static async Task ReclaimAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = Key("evt_1");
        WebhookReceiptClaim first = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        fixture.Clock.Advance(Lease);
        WebhookReceiptClaim second = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        Assert.Equal(WebhookReceiptOutcome.Claimed, second.Outcome);
        Assert.NotEqual(first.LeaseToken, second.LeaseToken);
        // The first request ends late: its complete and its release change
        // nothing.
        await fixture.Store.CompleteAsync(
            key,
            first.LeaseToken,
            fixture.Clock.GetUtcNow().AddHours(24),
            default
        );
        await fixture.Store.ReleaseAsync(key, first.LeaseToken, default);
        WebhookReceiptRecord row = await fixture.RowAsync();
        Assert.Equal(WebhookReceiptState.Processing, row.State);
        Assert.Equal(second.LeaseToken, row.LeaseToken);
        Assert.Same(
            WebhookReceiptClaim.InProgress,
            await fixture.Store.ClaimAsync(key, Lease, default)
        );
        await fixture.Store.CompleteAsync(
            key,
            second.LeaseToken,
            fixture.Clock.GetUtcNow().AddHours(24),
            default
        );
        Assert.Equal(
            WebhookReceiptState.Processed,
            (await fixture.RowAsync()).State
        );
    }

    private static async Task WindowAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = Key("evt_1");
        WebhookReceiptClaim claim = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        await fixture.Store.CompleteAsync(
            key,
            claim.LeaseToken,
            fixture.Clock.GetUtcNow().AddHours(1),
            default
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(59));
        Assert.Same(
            WebhookReceiptClaim.Processed,
            await fixture.Store.ClaimAsync(key, Lease, default)
        );
        fixture.Clock.Advance(TimeSpan.FromMinutes(1));
        WebhookReceiptClaim again = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        Assert.Equal(WebhookReceiptOutcome.Claimed, again.Outcome);
        Assert.Equal(
            WebhookReceiptState.Processing,
            (await fixture.RowAsync()).State
        );
    }

    private static async Task ApartAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey[] keys =
        [
            Key("evt_1", "tenant-a"),
            Key("evt_1", "tenant-b"),
            Key("evt_1", "Tenant-a"),
            Key("EVT_1", "tenant-a"),
            Key("evt_1", "tenant-a", "other"),
            Key("evt_1"),
        ];
        foreach (WebhookReceiptKey key in keys)
        {
            Assert.Equal(
                WebhookReceiptOutcome.Claimed,
                (await fixture.Store.ClaimAsync(key, Lease, default)).Outcome
            );
        }
        Assert.Equal(keys.Length, await fixture.CountAsync());
    }

    private static async Task ConcurrentAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = Key("evt_race");
        WebhookReceiptClaim[] claims = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(() =>
                        fixture.Store.ClaimAsync(key, Lease, default)
                    )
                )
        );
        Assert.Single(claims, claim =>
            claim.Outcome == WebhookReceiptOutcome.Claimed
        );
        Assert.All(
            claims.Where(claim =>
                claim.Outcome != WebhookReceiptOutcome.Claimed
            ),
            claim =>
                Assert.Equal(WebhookReceiptOutcome.InProgress, claim.Outcome)
        );
        Assert.Equal(1, await fixture.CountAsync());
    }

    private static async Task PurgeAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        // Processed with a window of one hour, processed with a window of a
        // day, and processing.
        WebhookReceiptKey shortWindow = Key("short");
        WebhookReceiptKey longWindow = Key("long");
        WebhookReceiptKey processing = Key("processing");
        foreach (WebhookReceiptKey key in new[] { shortWindow, longWindow })
        {
            WebhookReceiptClaim claim = await fixture.Store.ClaimAsync(
                key,
                Lease,
                default
            );
            await fixture.Store.CompleteAsync(
                key,
                claim.LeaseToken,
                fixture.Clock.GetUtcNow()
                    + (
                        key == shortWindow
                            ? TimeSpan.FromHours(1)
                            : TimeSpan.FromDays(1)
                    ),
                default
            );
        }
        await fixture.Store.ClaimAsync(processing, Lease, default);
        fixture.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, await fixture.Store.PurgeAsync(10, default));
        Assert.Equal(
            ["long", "processing"],
            await fixture.ReadAsync(context =>
                context
                    .Set<WebhookReceiptRecord>()
                    .OrderBy(row => row.ReceiptId)
                    .Select(row => row.ReceiptId)
                    .ToListAsync()
            )
        );
        // The processing row goes a day after its lease ended, the long
        // window when it ends.
        fixture.Clock.Advance(TimeSpan.FromHours(22));
        Assert.Equal(1, await fixture.Store.PurgeAsync(10, default));
        Assert.Equal("processing", (await fixture.RowAsync()).ReceiptId);
        fixture.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal(1, await fixture.Store.PurgeAsync(10, default));
        Assert.Equal(0, await fixture.CountAsync());
    }

    private static async Task LongestAsync(bool server)
    {
        await using WebhookReceiptFixture fixture =
            await WebhookReceiptFixture.CreateAsync(server);
        WebhookReceiptKey key = new(
            new string('r', 64),
            new string('P', 200),
            new string('~', 256)
        );
        WebhookReceiptClaim claim = await fixture.Store.ClaimAsync(
            key,
            Lease,
            default
        );
        await fixture.Store.CompleteAsync(
            key,
            claim.LeaseToken,
            fixture.Clock.GetUtcNow().AddDays(30),
            default
        );
        WebhookReceiptRecord row = await fixture.RowAsync();
        Assert.Equal(key.Id, row.ReceiptId);
        Assert.Equal(key.Partition, row.Partition);
        Assert.Equal(64, row.KeyHash.Length);
    }
}

// A context that maps only the receipts, on a SQLite file or the test server.
internal sealed class WebhookReceiptFixture
    : IDbContextFactory<WebhookReceiptFixture.ReceiptContext>,
        IAsyncDisposable
{
    private readonly DbContextOptions<ReceiptContext> _options;
    private readonly string? _file;

    public TestClock Clock { get; } = new(WebhookStoreFixture.Start);

    public EfWebhookReceiptStore<ReceiptContext> Store { get; }

    private WebhookReceiptFixture(
        DbContextOptions<ReceiptContext> options,
        string? file
    )
    {
        _options = options;
        _file = file;
        Store = new EfWebhookReceiptStore<ReceiptContext>(this, Clock);
    }

    public static async Task<WebhookReceiptFixture> CreateAsync(bool server)
    {
        DbContextOptions<ReceiptContext> options;
        string? file = null;
        if (server)
        {
            options = TestServer.Options<ReceiptContext>(
                TestServer.ConnectionString(TestServer.NewDatabase("receipts"))
            );
        }
        else
        {
            file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-receipts-" + Guid.NewGuid().ToString("N") + ".db"
            );
            options = new DbContextOptionsBuilder<ReceiptContext>()
                .UseSqlite("Data Source=" + file + ";Pooling=False")
                .Options;
        }
        var fixture = new WebhookReceiptFixture(options, file);
        await using ReceiptContext context = fixture.Open();
        await context.Database.EnsureCreatedAsync();
        return fixture;
    }

    public ReceiptContext Open() => new(_options);

    public ReceiptContext CreateDbContext() => Open();

    public async Task<T> ReadAsync<T>(Func<ReceiptContext, Task<T>> read)
    {
        await using ReceiptContext context = Open();
        return await read(context);
    }

    public Task<WebhookReceiptRecord> RowAsync() =>
        ReadAsync(context =>
            context.Set<WebhookReceiptRecord>().AsNoTracking().SingleAsync()
        );

    public Task<int> CountAsync() =>
        ReadAsync(context => context.Set<WebhookReceiptRecord>().CountAsync());

    public async ValueTask DisposeAsync()
    {
        if (_file is null)
        {
            await using ReceiptContext context = Open();
            await context.Database.EnsureDeletedAsync();
            return;
        }
        foreach (string path in new[] { _file, _file + "-wal", _file + "-shm" })
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }

    internal sealed class ReceiptContext(
        DbContextOptions<ReceiptContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyTasselliWebhookReceipts();
    }
}
