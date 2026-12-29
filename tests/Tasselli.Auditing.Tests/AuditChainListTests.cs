using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The list of the audit chains with their state.
public sealed partial class AuditChainTests
{
    [Fact]
    public Task TheListSaysHowFarEachRecordsChainIs() =>
        RecordsChainsAreListed(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheListSaysHowFarEachRecordsChainIs() =>
        RecordsChainsAreListed(true);

    [Fact]
    public Task TheListSaysHowFarEachAccessChainIs() =>
        AccessChainsAreListed(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheListSaysHowFarEachAccessChainIs() =>
        AccessChainsAreListed(true);

    [Fact]
    public Task ThePagesOfTheListHoldEveryChainOnce() => ChainPages(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePagesOfTheListHoldEveryChainOnce() =>
        ChainPages(true);

    [Fact]
    public Task ARetiredChainIsCoveredByTheCheckpointOfItsRetirement() =>
        RetiredChainIsListed(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARetiredChainIsCoveredByTheCheckpointOfItsRetirement() =>
        RetiredChainIsListed(true);

    [Fact]
    public Task TheListReadsTheDatabaseOfTheIndex() =>
        TenantChainsAreListed(false, false);

    [Fact]
    public Task TheListReadsTheDatabaseOfTheIndexInTheCatalog() =>
        TenantChainsAreListed(false, true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheListReadsTheDatabaseOfTheIndex() =>
        TenantChainsAreListed(true, false);

    // No sealer takes the lease of a closed chain, so what waits stays.
    [Fact]
    public async Task AClosedChainKeepsWhatWaits()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        AuditChainHead lease = (
            await f.Source.TryLeaseAsync(Chain, "sealer-a", 0, 1, default)
        )!;
        Assert.True(
            await f.Source.CloseAsync(
                lease,
                "sealer-a",
                AuditChainSealer.ClosedOwner,
                default
            )
        );
        await f.AddBatchesAsync("d");
        Assert.Equal(0, await f.SealAsync());

        AuditChainView chain = Assert.Single(await ChainsAsync(f));

        Assert.Equal(3, chain.SealedSequence);
        Assert.Equal(1, chain.Waiting);
        Assert.Null(chain.UncoveredSince);
    }

    [Fact]
    public async Task AChainThatASealerOnlyTookHasSequenceZero()
    {
        await using AuditFixture f = await WaitingAsync(1);
        Assert.NotNull(
            await f.Source.TryLeaseAsync(
                "Records:t0",
                "sealer-a",
                0,
                1,
                default
            )
        );

        AuditChainView chain = Assert.Single(await ChainsAsync(f));

        Listed([new("Records:t0", 0, 1, null, null, null)], [chain]);
    }

    [Fact]
    public async Task ARowWithAnImpossibleDateDoesNotStopTheList()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d");
        Assert.Equal(1, await f.SealAsync());
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditCheckpointRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.CreatedUtcTicks,
                        long.MinValue
                    )
                );
            await db.Set<AuditSealRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.SealedUtcTicks, long.MaxValue)
                );
        }

        AuditChainView chain = Assert.Single(await ChainsAsync(f));

        Assert.Equal(DateTimeOffset.MinValue, chain.CheckpointAt);
        Assert.Equal(DateTimeOffset.MaxValue, chain.UncoveredSince);
    }

    [Fact]
    public async Task AnInvalidChainQueryIsRefused()
    {
        await using AuditFixture f = await WaitingAsync(2);
        await using var access = AccessChainFixture.WithContext();
        await access.InitializeAsync();
        IAuditChainReader reader = ChainReader(f, access.Source);
        var records = new AuditChainQuery(AuditStream.Records) { Limit = 1 };
        string cursor = (await reader.ListAsync(records, default))!.NextCursor!;
        foreach (
            (AuditStream stream, short index) in new[]
            {
                (AuditStream.Records, (short)-1),
                (AuditStream.Access, (short)1),
                ((AuditStream)7, (short)0),
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        reader.TotalAsync(stream, index, default)
                    )
                ).Code
            );
        }

        foreach (
            AuditChainQuery invalid in new[]
            {
                records with
                {
                    Limit = 0,
                },
                records with
                {
                    Limit = AuditChainQuery.MaximumLimit + 1,
                },
                records with
                {
                    DatabaseIndex = -1,
                },
                new AuditChainQuery((AuditStream)7),
                new AuditChainQuery(AuditStream.Access) { DatabaseIndex = 1 },
                new AuditChainQuery(AuditStream.Access) { Cursor = cursor },
                records with
                {
                    DatabaseIndex = 1,
                    Cursor = cursor,
                },
                records with
                {
                    Cursor = "",
                },
                records with
                {
                    Cursor = "not a cursor",
                },
                records with
                {
                    Cursor = cursor[..4],
                },
                records with
                {
                    Cursor = new string('A', 1025),
                },
                records with
                {
                    Cursor = AuditChainCursor.Write(records, "Records:\0"),
                },
                records with
                {
                    Cursor = AuditChainCursor.Write(
                        records,
                        new string('a', AuditChains.MaximumChainIdLength + 1)
                    ),
                },
            }
        )
        {
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        reader.ListAsync(invalid, default)
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task WhatTheHostDoesNotHaveIsNotListed()
    {
        await using AuditFixture f = await WaitingAsync(1);
        await using var access = AccessChainFixture.WithContext();
        await access.InitializeAsync();

        IAuditChainReader reader = ChainReader(f);
        Assert.Null(await reader.TotalAsync(AuditStream.Records, 1, default));
        Assert.Null(await reader.TotalAsync(AuditStream.Access, 0, default));
        Assert.Null(
            await reader.ListAsync(
                new AuditChainQuery(AuditStream.Records) { DatabaseIndex = 1 },
                default
            )
        );
        Assert.Null(
            await reader.ListAsync(
                new AuditChainQuery(AuditStream.Access),
                default
            )
        );
        // A source of the host has no list.
        Assert.Null(
            await ChainReader(f, new RacingSource(access.Source))
                .ListAsync(new AuditChainQuery(AuditStream.Access), default)
        );
        // The context maps the access tables only.
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AccessChainContext>>(access);
        services.AddTasselliAuditChainReader<AccessChainContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Null(
            await provider
                .GetRequiredService<IAuditChainReader>()
                .TotalAsync(AuditStream.Records, 0, default)
        );
        Assert.Null(
            await provider
                .GetRequiredService<IAuditChainReader>()
                .ListAsync(new AuditChainQuery(AuditStream.Records), default)
        );
    }

    [Fact]
    public async Task TheContextFactoryServesTheRecordsOnly()
    {
        await using AuditFixture f = await WaitingAsync(1);
        await using AuditFixture every = await WaitingAsync(2);
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        services.AddTasselliAuditTrail<AuditTestContext>();
        await using (ServiceProvider without = services.BuildServiceProvider())
        {
            Assert.Null(without.GetService<IAuditChainReader>());
        }
        services.AddTasselliAuditChainReader<AuditTestContext>(_ => every);
        await using ServiceProvider provider = services.BuildServiceProvider();

        AuditChainPage page = (
            await provider
                .GetRequiredService<IAuditChainReader>()
                .ListAsync(new AuditChainQuery(AuditStream.Records), default)
        )!;

        Assert.Equal(
            ["Records:t0", "Records:t1"],
            page.Items.Select(chain => chain.ChainId)
        );
    }

    [Theory]
    [InlineData(false, false, true)]
    [InlineData(false, true, true)]
    [InlineData(true, false, true)]
    [InlineData(true, true, false)]
    public async Task StartRefusesAContextFactoryWithADatabasePerTenant(
        bool several,
        bool factory,
        bool starts
    )
    {
        await using var f = new AuditFixture();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        builder.Services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        if (several)
        {
            builder.Services.AddSingleton<ITenantDatabaseRouter>(
                new FakeTenantRouter(1)
            );
        }
        else
        {
            builder.Services.AddTasselliSingleTenantDatabase<AuditTestContext>();
        }
        builder.Services.AddTasselliAuditChainReader<AuditTestContext>(
            factory ? _ => f : null
        );
        using IHost host = builder.Build();

        if (starts)
        {
            await host.StartAsync();
            await host.StopAsync();
            return;
        }
        Assert.Contains(
            "contextFactory",
            (
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    host.StartAsync()
                )
            ).Message,
            StringComparison.Ordinal
        );
    }

    // The entries, the seals and the checkpoints grow for ever; the queue and
    // the heads do not.
    [Fact]
    public async Task TheListSearchesWhatGrowsForEver()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d", "e");
        var plan = new PlanReader();
        DbContextOptions<AuditTestContext> options =
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .AddInterceptors(plan)
                .Options;
        IAuditChainListSource source =
            new EfRecordsChainSource<AuditTestContext>(_ =>
                ValueTask.FromResult<DbContext>(new AuditTestContext(options))
            );

        Assert.Single((await source.ListChainsAsync(null, 10, default))!);

        // The heads, the queue and the two together.
        string[] read = ["a", "a0", "u"];
        Assert.All(
            plan.Steps.Where(step =>
                step.StartsWith("SCAN", StringComparison.Ordinal)
            ),
            step => Assert.Contains(step.Split(' ')[1], read)
        );
        Assert.Equal(
            9,
            plan.Steps.Count(step =>
                step.StartsWith("SEARCH", StringComparison.Ordinal)
            )
        );

        plan.Steps.Clear();
        Assert.NotNull(await source.SumChainsAsync(default));
        string[] scanned = ["a", "a0"];
        Assert.All(
            plan.Steps.Where(step =>
                step.StartsWith("SCAN", StringComparison.Ordinal)
            ),
            step => Assert.Contains(step.Split(' ')[1], scanned)
        );
        Assert.Equal(
            // The queue twice, then the last checkpoint and the first seal.
            8,
            plan.Steps.Count(step =>
                step.StartsWith("SEARCH a", StringComparison.Ordinal)
            )
        );
    }

    // What the servers would be sent, without one: the query translates, is
    // cut at the limit and reads the queue once.
    [Theory]
    [InlineData("postgres", "LIMIT @", "audit_pending")]
    [InlineData("sqlserver", "TOP(@", "audit_pending")]
    [InlineData("postgres", "LIMIT @", "access_pending")]
    [InlineData("sqlserver", "TOP(@", "access_pending")]
    public async Task TheListTranslatesOnEveryServer(
        string server,
        string limit,
        string queue
    )
    {
        var sent = new SentCommand();
        DbContextOptions<TContext> Options<TContext>()
            where TContext : DbContext
        {
            var builder = new DbContextOptionsBuilder<TContext>();
            _ =
                server == "postgres"
                    ? builder.UseNpgsql("Host=postgres.invalid")
                    : builder.UseSqlServer("Server=sqlserver.invalid");
            return builder.AddInterceptors(sent, new NoConnection()).Options;
        }
        IAuditChainListSource source =
            queue == "audit_pending"
                ? new EfRecordsChainSource<AuditTestContext>(_ =>
                    ValueTask.FromResult<DbContext>(
                        new AuditTestContext(Options<AuditTestContext>())
                    )
                )
                : new EfAccessChainSource<AccessChainContext>(
                    new OptionsFactory(Options<AccessChainContext>())
                );

        await Assert.ThrowsAsync<CommandSentException>(() =>
            source.ListChainsAsync("Records:a", 51, default)
        );

        Assert.Contains(limit, sent.Text, StringComparison.Ordinal);
        Assert.Equal(2, sent.Text!.Split(queue).Length);
        // A default for a missing checkpoint makes SQL Server read every
        // seal of a chain in place of the first one after the checkpoint.
        Assert.DoesNotContain("COALESCE", sent.Text, StringComparison.Ordinal);

        // The queue answers nothing, then the chains are sent. SQL Server
        // takes no aggregate over a subquery, only over a table of them.
        sent.Empty = 1;
        await Assert.ThrowsAsync<CommandSentException>(() =>
            source.SumChainsAsync(default)
        );

        Assert.StartsWith(
            server == "postgres" ? "SELECT min(" : "SELECT MIN([s].[value])",
            sent.Text,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("COALESCE", sent.Text, StringComparison.Ordinal);
    }

    private static async Task RecordsChainsAreListed(bool postgres)
    {
        await using var f = new AuditFixture(postgres, tenants: true);
        await f.InitializeAsync();
        // Sealed and covered; sealed beyond the checkpoint, with two that
        // wait; never taken by a sealer.
        for (int index = 0; index < 3; index++)
        {
            await WaitAsync(f, "covered");
            await WaitAsync(f, "open");
        }
        Assert.Equal(3, await f.SealAsync("Records:covered"));
        Assert.Equal(3, await f.SealAsync("Records:open"));
        DateTimeOffset signed = f.Clock.GetUtcNow();
        await WaitAsync(f, "open");
        Assert.Equal(1, await f.SealAsync("Records:open"));
        DateTimeOffset uncovered = f.Clock.GetUtcNow();
        await WaitAsync(f, "open");
        Assert.Equal(1, await f.SealAsync("Records:open"));
        await WaitAsync(f, "open");
        await WaitAsync(f, "open");
        await WaitAsync(f, "untaken");
        await AddRowsThatDoNotWaitAsync(f);

        IReadOnlyList<AuditChainView> chains = await ChainsAsync(f);

        Listed(
            [
                new("Records:covered", 3, 0, 3, signed, null),
                new("Records:open", 5, 2, 3, signed, uncovered),
                new("Records:untaken", null, 1, null, null, null),
            ],
            chains
        );
        string key = (
            await f.Source.LastCheckpointAsync("Records:covered", default)
        )!.KeyId;
        Assert.Equal([key, key, null], chains.Select(c => c.CheckpointKeyId));
        await WaitsLikeAVerificationAsync(f.Source, chains);
    }

    // A queue row of a sealed entry, of an entry that does not exist and of
    // an entry of another chain: the sealer takes none of them.
    private static async Task AddRowsThatDoNotWaitAsync(AuditFixture f)
    {
        AuditEntryRecord moved = AuditEntryReaderTests.Row(
            "Records:covered",
            "batch",
            f.Clock.GetUtcNow().UtcTicks
        );
        await using AuditTestContext db = f.CreateDbContext();
        Guid done = await db.Set<AuditSealRecord>()
            .Where(seal => seal.ChainId == "Records:open")
            .Select(seal => seal.EntryId)
            .FirstAsync();
        db.Add(moved);
        db.AddRange(
            new AuditPendingRecord { EntryId = done, ChainId = "Records:open" },
            new AuditPendingRecord
            {
                EntryId = Guid.NewGuid(),
                ChainId = "Records:open",
            },
            // The only row of its chain, which is then not listed.
            new AuditPendingRecord
            {
                EntryId = moved.Id,
                ChainId = "Records:ghost",
            }
        );
        await db.SaveChangesAsync();
    }

    private static async Task AccessChainsAreListed(bool postgres)
    {
        await using var records = new AuditFixture();
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        await f.LoginAsync();
        long last = await f.SealAsync();
        Assert.True(last > 0);
        AuditCheckpoint checkpoint = await f.SignHeadAsync()
            ?? (await f.Source.LastCheckpointAsync(AccessChain, default))!;
        Assert.Equal(last, checkpoint.Sequence);
        f.Clock.Advance(TimeSpan.FromSeconds(1));
        await f.FailAsync();
        Assert.Equal(
            1,
            await new AuditChainSealer(
                new AuditSealerSettings { CheckpointEvery = 100 },
                f.Signer,
                [],
                f.Clock
            ).SealAsync(f.Source, AccessChain, "sealer-a", default)
        );
        DateTimeOffset uncovered = f.Clock.GetUtcNow();
        for (int index = 0; index < 2; index++)
        {
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            await f.FailAsync();
        }
        List<AuthenticationAuditRecord> audits = await f.AuditsAsync();
        Guid moved = audits[^1].Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AccessPendingRecord>()
                .Where(row => row.AuditId == moved)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainId, "Access:ghost")
                );
            db.AddRange(
                new AccessPendingRecord
                {
                    AuditId = audits[0].Id,
                    ChainId = AccessChain,
                },
                new AccessPendingRecord
                {
                    AuditId = Guid.NewGuid(),
                    ChainId = AccessChain,
                }
            );
            await db.SaveChangesAsync();
        }

        AuditChainPage page = (
            await ChainReader(records, f.Source)
                .ListAsync(new AuditChainQuery(AuditStream.Access), default)
        )!;

        Assert.Null(page.NextCursor);
        Listed(
            [
                new(
                    AccessChain,
                    last + 1,
                    1,
                    last,
                    new DateTimeOffset(
                        checkpoint.CreatedUtcTicks,
                        TimeSpan.Zero
                    ),
                    uncovered
                ),
            ],
            page.Items
        );
        Assert.Equal(checkpoint.KeyId, page.Items[0].CheckpointKeyId);
        await WaitsLikeAVerificationAsync(f.Source, page.Items);
        await TotalsAreOfTheListAsync(
            ChainReader(records, f.Source),
            AuditStream.Access,
            f.Source,
            page.Items
        );
    }

    // Names that databases order in different ways.
    private static async Task ChainPages(bool postgres)
    {
        await using var f = new AuditFixture(postgres);
        await f.InitializeAsync();
        string[] headed =
        [
            "Records:a",
            "Records:a-b",
            "Records:a.b",
            "Records:a_b",
            "Records:a0",
            "Records:s0.c-a",
        ];
        string[] waiting =
        [
            "Records:ab",
            "Records:a-c",
            "Records:a.c",
            "Records:s0.c-a.r2",
            "Records:s0-c-a",
            "Records:a_b",
            "Records:" + new string('z', AuditChains.MaximumPartitionLength),
        ];
        await using (AuditTestContext db = f.CreateDbContext())
        {
            db.AddRange(
                headed.Select(chain => new AuditChainHeadRecord
                {
                    ChainId = chain,
                    ChainHash = AuditHashes.Genesis(chain),
                })
            );
            foreach (string chain in waiting)
            {
                AuditEntryRecord entry = AuditEntryReaderTests.Row(
                    chain,
                    "batch",
                    1
                );
                db.AddRange(
                    entry,
                    new AuditPendingRecord
                    {
                        EntryId = entry.Id,
                        ChainId = chain,
                        RecordedUtcTicks = 1,
                    }
                );
            }
            await db.SaveChangesAsync();
        }
        string[] expected = [.. headed.Union(waiting)];
        IAuditChainReader reader = ChainReader(f);
        string[] whole =
        [
            .. (await ChainsAsync(f)).Select(chain => chain.ChainId),
        ];
        Assert.Equal(
            expected.Order(StringComparer.Ordinal),
            whole.Order(StringComparer.Ordinal)
        );

        foreach (int limit in new[] { 1, 5, expected.Length })
        {
            var paged = new List<AuditChainView>();
            var query = new AuditChainQuery(AuditStream.Records)
            {
                Limit = limit,
            };
            do
            {
                AuditChainPage page = (await reader.ListAsync(query, default))!;
                Assert.InRange(page.Items.Length, 1, limit);
                paged.AddRange(page.Items);
                query = query with { Cursor = page.NextCursor };
            } while (query.Cursor is not null);
            Assert.Equal(whole, paged.Select(chain => chain.ChainId));
            Assert.All(paged, chain =>
                Assert.Equal(
                    waiting.Contains(chain.ChainId) ? 1 : 0,
                    chain.Waiting
                )
            );
        }
    }

    private static async Task RetiredChainIsListed(bool postgres)
    {
        await using AuditFixture f = await SealedAsync(postgres, 3);
        DateTimeOffset signed = f.Clock.GetUtcNow();
        await f.AddBatchesAsync("d");
        Assert.Equal(1, await f.SealAsync());
        DateTimeOffset uncovered = f.Clock.GetUtcNow();
        Assert.Equal(
            3,
            await f.Source.DeleteRetiredBatchAsync(Chain, 3, 10, default)
        );
        await f.Source.DeleteRetiredCheckpointsAsync(Chain, 3, default);

        Listed([new(Chain, 4, 0, 3, signed, uncovered)], await ChainsAsync(f));
    }

    private static async Task TenantChainsAreListed(bool postgres, bool catalog)
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres,
            2,
            plainAccount: true,
            catalog: catalog
        );
        await tenants.WriteAsync(1, "s1.c-acme");
        await tenants.WriteAsync(2, "s2.c-beta");
        await tenants.WriteAsync(2, "s2.c-beta");
        var services = new ServiceCollection();
        services.AddSingleton<ITenantDatabaseRouter>(tenants.Router);
        services.AddTasselliAuditChainReader<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        IAuditChainReader reader =
            provider.GetRequiredService<IAuditChainReader>();
        async Task<AuditChainPage?> ListAsync(short index) =>
            await reader.ListAsync(
                new AuditChainQuery(AuditStream.Records)
                {
                    DatabaseIndex = index,
                },
                default
            );

        Listed(
            [new("Records:s1.c-acme", null, 1, null, null, null)],
            (await ListAsync(1))!.Items
        );
        Listed(
            [new("Records:s2.c-beta", null, 2, null, null, null)],
            (await ListAsync(2))!.Items
        );
        // The catalog reads for an unknown index at most once a second.
        tenants.Catalog?.Advance(TimeSpan.FromSeconds(2));
        Assert.Null(await ListAsync(3));
        // The account database has no audit trail.
        Assert.Null(await ListAsync(0));
    }

    // One meaning of waiting: what a verification of the chain counts and
    // what the sealer reads.
    private static async Task WaitsLikeAVerificationAsync(
        IAuditChainSource source,
        IReadOnlyList<AuditChainView> chains
    )
    {
        foreach (AuditChainView chain in chains)
        {
            Assert.Equal(
                (
                    await new AuditChainVerifier([]).VerifySourceAsync(
                        source,
                        chain.ChainId,
                        []
                    )
                ).Waiting,
                chain.Waiting
            );
            Assert.Equal(
                (
                    await source.ReadPendingAsync(chain.ChainId, 100, default)
                ).Count,
                chain.Waiting
            );
        }
    }

    // A view writes no content of its own, so a failure would not say what
    // differs.
    private static void Listed(
        AuditChainView[] expected,
        IEnumerable<AuditChainView> actual
    )
    {
        static object?[] Parts(AuditChainView chain) =>
            [
                chain.ChainId,
                chain.SealedSequence,
                chain.Waiting,
                chain.CheckpointSequence,
                chain.CheckpointAt,
                chain.UncoveredSince,
            ];
        Assert.Equal(expected.Select(Parts), actual.Select(Parts));
    }

    private static async Task TotalsAreOfTheListAsync(
        IAuditChainReader reader,
        AuditStream stream,
        IAuditChainSource source,
        IReadOnlyList<AuditChainView> chains
    )
    {
        long? oldest = null;
        foreach (AuditChainView chain in chains.Where(item => item.Waiting > 0))
        {
            long recorded = (
                await ((IAuditPendingSource)source).CountPendingAsync(
                    chain.ChainId,
                    default
                )
            )
                .OldestUtcTicks!
                .Value;
            oldest = Math.Min(oldest ?? recorded, recorded);
        }

        AuditChainTotals totals = (
            await reader.TotalAsync(stream, 0, default)
        )!;

        Assert.Equal(chains.Sum(chain => chain.Waiting), totals.Waiting);
        Assert.Equal(oldest, totals.WaitingSince?.UtcTicks);
        Assert.Equal(
            chains.Min(chain => chain.UncoveredSince),
            totals.UncoveredSince
        );
    }

    private static async Task<IReadOnlyList<AuditChainView>> ChainsAsync(
        AuditFixture f
    )
    {
        AuditChainPage page = (
            await ChainReader(f)
                .ListAsync(new AuditChainQuery(AuditStream.Records), default)
        )!;
        Assert.Null(page.NextCursor);
        await TotalsAreOfTheListAsync(
            ChainReader(f),
            AuditStream.Records,
            f.Source,
            page.Items
        );
        return page.Items;
    }

    private static IAuditChainReader ChainReader(
        AuditFixture f,
        params IAuditChainSource[] sources
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(f);
        foreach (IAuditChainSource source in sources)
        {
            services.AddSingleton(source);
        }
        services.AddTasselliAuditChainReader<AuditTestContext>();
        return services
            .BuildServiceProvider()
            .GetRequiredService<IAuditChainReader>();
    }

    private sealed class CommandSentException : Exception;

    // Keeps the first command instead of sending it.
    private sealed class SentCommand : DbCommandInterceptor
    {
        public string? Text { get; private set; }

        /// <summary>How many commands get an answer without rows.</summary>
        public int Empty { get; set; }

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Text = command.CommandText;
            if (Empty-- > 0)
            {
                using var none = new DataTable();
                return ValueTask.FromResult(
                    InterceptionResult<DbDataReader>.SuppressWithResult(
                        none.CreateDataReader()
                    )
                );
            }
            throw new CommandSentException();
        }
    }

    private sealed class NoConnection : DbConnectionInterceptor
    {
        public override ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => ValueTask.FromResult(InterceptionResult.Suppress());
    }

    private sealed class OptionsFactory(
        DbContextOptions<AccessChainContext> options
    ) : IDbContextFactory<AccessChainContext>
    {
        public AccessChainContext CreateDbContext() => new(options);
    }
}
