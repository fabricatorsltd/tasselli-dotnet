using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Usage;
using Tasselli.Authentication;
using Tasselli.Infrastructure.Usage;
using Tasselli.Integrations.Tests;
using static Tasselli.Search.Tests.UsageHarness;

namespace Tasselli.Search.Tests;

// The usage stage of the subject erasure, through the real SubjectEraser, so
// the account key the eraser computes is the one the rows carry.
public sealed class UsageErasureTests
{
    [Fact]
    public Task TheSubjectsRowsAreDeletedAndARerunIsAskedOnSqlite() =>
        ErasesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TheSubjectsRowsAreDeletedAndARerunIsAskedOnTheTestServer() =>
        ErasesAsync(true);

    [Fact]
    public async Task ADecoyRunReadsTheRowsChangesNoneAndLooksLikeARealRun()
    {
        await using UsageHarness h = await CreateAsync(StoreKind.Sqlite);
        FakeIdentity identity = new();
        FakeDecoyCatalog decoys = new();
        decoys.AddAccount(Subject(3), "decoy-login");
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(3), scope, Page("a"));
        await h.RecordAsync(Caller(4), scope, Page("a"));
        TimeSpan delay = new UsageOptions().ErasureRerunAfter;

        SubjectErasureReport decoy = await Eraser(h, identity, decoys)
            .EraseAsync(new(Subject(3), "staff-1"), default);
        SubjectErasureReport real = await Eraser(h, identity, decoys)
            .EraseAsync(new(Subject(4), "staff-1"), default);

        Assert.Single(await h.RowsAsync(3, scope));
        Assert.Empty(await h.RowsAsync(4, scope));
        // The same shape, the same rerun and the same final status.
        Assert.Equal(real.Status, decoy.Status);
        Assert.Equal(delay, decoy.RerunAfter);
        Assert.Equal(real.RerunAfter, decoy.RerunAfter);
        Assert.Equal(ShapeOf(real), ShapeOf(decoy));
        SubjectErasureStoreReport entries = decoy.Stores.Single(store =>
            store.Store == "usage_entries"
        );
        Assert.Equal(0, entries.Deleted);
        Assert.Equal(delay, entries.RerunAfter);
    }

    [Fact]
    public async Task TheUsageStoreRunsEvenWhenAProductParticipantFailedAndStoppedTheOthers()
    {
        await using UsageHarness h = await CreateAsync(StoreKind.Sqlite);
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(1), scope, Page("a"));
        SubjectErasureOptions options = new()
        {
            StopProductsAfterFailure = true,
        };

        SubjectErasureReport report = await Eraser(
                h,
                new FakeIdentity(),
                null,
                options,
                [
                    new Participant("product.first", fail: true),
                    new Participant("product.second", fail: false),
                ]
            )
            .EraseAsync(new(Subject(1), "staff-1"), default);

        Assert.Empty(await h.RowsAsync(1, scope));
        Assert.Equal(
            SubjectErasureOutcome.Done,
            report
                .Stores.Single(store => store.Store == "usage_entries")
                .Outcome
        );
        Assert.Equal(
            SubjectErasureErrors.ParticipantNotRun,
            report
                .Stores.Single(store => store.Participant == "product.second")
                .ErrorCode
        );
    }

    [Fact]
    public async Task TheStoreAloneRegistersTheErasureThatRemovesTheRows()
    {
        await using UsageHarness h = await CreateAsync(StoreKind.Sqlite);
        WorkScope scope = Scope();
        await h.RecordAsync(Caller(1), scope, Page("a"));
        await h.RecordAsync(Caller(2), scope, Page("a"));
        ServiceCollection services = new();
        services.AddSingleton(h.Database!.Factory());
        services.AddTasselliUsageStore<UsageContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        ISubjectErasureStore[] stores =
        [
            .. provider.GetServices<ISubjectErasureStore>(),
        ];
        Assert.Equal("tasselli.usage", Assert.Single(stores).Name);

        SubjectErasureReport report = await Eraser(
                h,
                new FakeIdentity(),
                stores: stores
            )
            .EraseAsync(new(Subject(1), "staff-1"), default);

        Assert.Equal(
            1,
            report
                .Stores.Single(store => store.Store == "usage_entries")
                .Deleted
        );
        Assert.Empty(await h.RowsAsync(1, scope));
        Assert.Single(await h.RowsAsync(2, scope));
    }

    [Fact]
    public async Task TheRegistrationIsRefusedWithoutTheStoreOrOverAnotherContext()
    {
        ServiceCollection none = new();
        Assert.Throws<InvalidOperationException>(() =>
            none.AddTasselliUsageErasure<UsageContext>()
        );

        ServiceCollection other = new();
        other.AddDbContextFactory<UsageContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        other.AddTasselliUsageStore<UsageContext>();
        Assert.Throws<InvalidOperationException>(() =>
            other.AddTasselliUsageErasure<OtherContext>()
        );
        // A second store over another context adds no erasure over it.
        other.AddTasselliUsageStore<OtherContext>();
        Assert.Single(other, item =>
            item.ServiceType == typeof(ISubjectErasureStore)
        );

        ServiceCollection ok = new();
        ok.AddDbContextFactory<UsageContext>(options =>
            options.UseSqlite("Data Source=:memory:")
        );
        ok.AddTasselliUsageStore<UsageContext>();
        ok.AddTasselliUsageErasure<UsageContext>();
        await using ServiceProvider provider = ok.BuildServiceProvider();
        ISubjectErasureStore store = Assert.Single(
            provider.GetServices<ISubjectErasureStore>()
        );
        Assert.Equal("tasselli.usage", store.Name);
        Assert.Equal(SubjectErasureStage.Product, store.Stage);
    }

    private static async Task ErasesAsync(bool server)
    {
        await using UsageHarness h = await CreateAsync(
            server ? StoreKind.Server : StoreKind.Sqlite
        );
        FakeIdentity identity = new();
        WorkScope one = Scope();
        WorkScope two = Scope("t-99", "c-1", "billing");
        await h.RecordAsync(Caller(1), one, Page("a"), Record("order:1"));
        await h.RecordAsync(Caller(1), two, Page("a"));
        await h.RecordAsync(Caller(2), one, Page("a"));
        await h.With(memory => memory.SetEnabledAsync(Caller(1), false));
        // Opted out, the subject still has a flag; a write that slipped in
        // before it is a row too.
        string key = UsageKeys.SubjectKey(Subject(1));
        await h.Store.InsertAsync(
            key,
            UsageKeys.ScopeKey(one),
            UsageKeys.TenantKey(one.Tenant),
            new UsageRow(UsageKind.Page, "late", 1, 1, 1_209_600, 1, 1)
        );
        var id = Guid.NewGuid();
        TimeSpan delay = new UsageOptions().ErasureRerunAfter;

        SubjectErasureReport report = await Eraser(h, identity)
            .EraseAsync(new(Subject(1), "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Incomplete, report.Status);
        Assert.Equal(delay, report.RerunAfter);
        SubjectErasureStoreReport entries = report.Stores.Single(store =>
            store.Store == "usage_entries"
        );
        Assert.Equal("tasselli.usage", entries.Participant);
        Assert.Equal(SubjectErasureOutcome.Done, entries.Outcome);
        Assert.Equal(1, entries.Deleted);
        Assert.Equal(delay, entries.RerunAfter);
        Assert.Equal(
            1,
            report
                .Stores.Single(store => store.Store == "usage_opt_outs")
                .Deleted
        );
        Assert.Empty(await h.RowsAsync(1, one));
        Assert.Empty(await h.RowsAsync(1, two));
        Assert.Single(await h.RowsAsync(2, one));
        Assert.True(await h.With(memory => memory.IsEnabledAsync(Subject(1))));

        // A tab flushed a batch before the Erased end: the rerun removes it.
        await h.Store.InsertAsync(
            key,
            UsageKeys.ScopeKey(one),
            UsageKeys.TenantKey(one.Tenant),
            new UsageRow(UsageKind.Page, "in-flight", 1, 1, 1_209_600, 1, 1)
        );
        h.Clock.Advance(delay / 2);
        SubjectErasureReport early = await Eraser(h, identity)
            .EraseAsync(new(Subject(1), "staff-1") { ErasureId = id }, default);
        Assert.Equal(SubjectErasureStatus.Incomplete, early.Status);
        Assert.Equal(delay - delay / 2, early.RerunAfter);
        Assert.Empty(await h.RowsAsync(1, one));

        await h.Store.InsertAsync(
            key,
            UsageKeys.ScopeKey(one),
            UsageKeys.TenantKey(one.Tenant),
            new UsageRow(UsageKind.Page, "later", 1, 1, 1_209_600, 1, 1)
        );
        h.Clock.Advance(delay);
        SubjectErasureReport rerun = await Eraser(h, identity)
            .EraseAsync(new(Subject(1), "staff-1") { ErasureId = id }, default);

        Assert.Equal(SubjectErasureStatus.Completed, rerun.Status);
        Assert.Null(rerun.RerunAfter);
        Assert.All(rerun.Stores, store => Assert.Null(store.RerunAfter));
        Assert.Empty(await h.RowsAsync(1, one));
        Assert.Single(await h.RowsAsync(2, one));
    }

    private static (string, string, SubjectErasureOutcome, TimeSpan?)[] ShapeOf(
        SubjectErasureReport report
    ) =>
        [
            .. report.Stores.Select(store =>
                (
                    store.Participant,
                    store.Store,
                    store.Outcome,
                    store.RerunAfter
                )
            ),
        ];

    private static SubjectEraser Eraser(
        UsageHarness h,
        FakeIdentity identity,
        FakeDecoyCatalog? decoys = null,
        SubjectErasureOptions? options = null,
        ISubjectErasureParticipant[]? participants = null,
        ISubjectErasureStore[]? stores = null
    ) =>
        new(
            identity,
            stores
                ??
                [
                    new EfUsageErasure<UsageContext>(
                        h.Database!.Factory(),
                        Options.Create(new UsageOptions())
                    ),
                ],
            participants ?? [],
            Options.Create(options ?? new SubjectErasureOptions()),
            h.Clock,
            null,
            decoys,
            null
        );

    private sealed class OtherContext(DbContextOptions<OtherContext> options)
        : DbContext(options);

    private sealed class Participant(string name, bool fail)
        : ISubjectErasureParticipant
    {
        public string Name => name;

        public SubjectErasureStage Stage => SubjectErasureStage.Product;

        public ImmutableArray<string> Stores => ["store"];

        public Task<ImmutableArray<SubjectErasureStoreReport>> EraseAsync(
            SubjectErasureContext context,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<ImmutableArray<SubjectErasureStoreReport>>([
                new(
                    name,
                    "store",
                    fail
                        ? SubjectErasureOutcome.Failed
                        : SubjectErasureOutcome.Done
                ),
            ]);
    }

    // The identity stage in memory: the event of an erasure is written once,
    // so a rerun with the same id finds when the first run happened.
    private sealed class FakeIdentity : ISubjectErasureIdentity
    {
        private readonly Dictionary<Guid, DateTimeOffset> _events = [];

        public Task<SubjectErasurePreflight> PreflightAsync(
            SubjectErasureScope scope,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new SubjectErasurePreflight(false, null, 0)
                {
                    EventAt = _events.TryGetValue(
                        scope.ErasureId,
                        out DateTimeOffset at
                    )
                        ? at
                        : null,
                }
            );

        public Task<SubjectErasureIdentityResult> EraseAsync(
            SubjectErasureScope scope,
            string actorKey,
            SubjectErasurePreflight preflight,
            CancellationToken cancellationToken
        )
        {
            bool written = _events.TryAdd(scope.ErasureId, scope.Now);
            return Task.FromResult(
                new SubjectErasureIdentityResult([], written)
            );
        }

        public Task<bool> AccountExistsAsync(
            string accountKey,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<LegacySubjectBinding> BindLegacyAsync(
            string authority,
            string legacyUserId,
            string accountKey,
            string? tenantPartition,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new LegacySubjectBinding(LegacySubjectProof.NothingFound, false)
            );
    }
}
