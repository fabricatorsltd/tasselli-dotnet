using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;
using Tasselli.Detection.Signals;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// The provider matrix of the detection stores (design 10.3, 19). Every
// scenario is written once in ProviderScenarios and run here on SQLite and in
// DetectionPostgresTests on PostgreSQL; the SQL Server side has no live
// server and is checked in DetectionSqlServerTests.
// Kept serial with the decoy registry tests because the floods and the
// dispatchers load the shared machine and write the process-wide metrics
// other classes listen to.
[Collection(DecoyRegistryCollection.Name)]
public sealed partial class DetectionProviderTests(ITestOutputHelper output)
{
    [Fact]
    public void SqliteDdlUsesTheDesignTypes()
    {
        string sql = DdlProbe.Ddl<DetectionPlainDdlContext>(options =>
            options.UseSqlite("Data Source=unused.db")
        );

        string registry = DdlProbe.TableMatching(
            sql,
            "\"security_decoy_registry\""
        );
        Assert.Contains(
            "\"ShardId\" INTEGER NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"KeyId\" TEXT NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Ciphertext\" BLOB NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Version\" INTEGER NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        string signals = DdlProbe.TableMatching(sql, "\"security_signals\"");
        Assert.Contains(
            "\"Id\" TEXT NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"HourBucket\" INTEGER NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"SubjectTag\" TEXT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Sealed\" BLOB NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        string markers = DdlProbe.TableMatching(
            sql,
            "\"security_alert_markers\""
        );
        Assert.Contains(
            "\"Key\" TEXT NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Count\" INTEGER NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        string deliveries = DdlProbe.TableMatching(
            sql,
            "\"security_alert_deliveries\""
        );
        Assert.Contains(
            "\"State\" INTEGER NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"LeaseToken\" TEXT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Sealed\" BLOB NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
    }

    // No server is needed to generate the PostgreSQL DDL.
    [Fact]
    public void PostgresDdlWithoutAServerUsesTheDesignTypes()
    {
        string sql = DdlProbe.Ddl<DetectionDdlContext>(options =>
            options.UseNpgsql("Host=postgres.invalid;Database=tasselli")
        );

        string registry = DdlProbe.TableMatching(
            sql,
            "detect\\.security_decoy_registry"
        );
        Assert.Contains(
            "\"ShardId\" integer NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"KeyId\" character varying(64) NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Ciphertext\" bytea NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Version\" bigint NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        string signals = DdlProbe.TableMatching(
            sql,
            "detect\\.security_signals"
        );
        Assert.Contains(
            "\"Id\" uuid NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"HourBucket\" bigint NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"SubjectTag\" character varying(64)",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Sealed\" bytea NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        string markers = DdlProbe.TableMatching(
            sql,
            "detect\\.security_alert_markers"
        );
        Assert.Contains(
            "\"Key\" character varying(64) NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Count\" integer NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        string deliveries = DdlProbe.TableMatching(
            sql,
            "detect\\.security_alert_deliveries"
        );
        Assert.Contains(
            "\"State\" integer NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"LeaseToken\" uuid",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"Sealed\" bytea NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "DEFAULT",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("CHECK", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(
            "WHERE",
            string.Join(
                "\n",
                IndexPattern().Matches(sql).Select(match => match.Value)
            ),
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Theory]
    [InlineData(16)]
    [InlineData(64)]
    public async Task SqliteExclusionAtMaxPerPlacementFiltersAllThreeKeyTypes(
        int max
    )
    {
        await ProviderScenarios.PlacementExclusionAsync(
            DetectionProvider.Sqlite,
            max
        );
    }

    [Theory]
    [InlineData(1_000)]
    [InlineData(1_500)]
    public async Task SqliteExclusionAtMaxGlobalExclusionFiltersAllThreeKeyTypes(
        int max
    )
    {
        await ProviderScenarios.GlobalExclusionAsync(
            DetectionProvider.Sqlite,
            max
        );
    }

    [Fact]
    public void SqliteGlobalExclusionRefusesOneListPastTheBudgetAtPaddedSize()
    {
        ProviderScenarios.GlobalBudgetBoundary(1_000);
        ProviderScenarios.GlobalBudgetBoundary(1_500);
    }

    [Fact]
    public async Task SqliteExclusionParametersFollowThePaddedSizeTheBudgetCounts()
    {
        await ProviderScenarios.ExclusionParameterCountsAsync(
            DetectionProvider.Sqlite
        );
    }

    [Fact]
    public async Task SqliteExclusionQueryAcceptsTheImmutableArrayInline()
    {
        await ProviderScenarios.InlineImmutableArrayAsync(
            DetectionProvider.Sqlite
        );
    }

    [Fact]
    public async Task SqliteTwoDispatchersNeverDeliverARowTwice()
    {
        await ProviderScenarios.TwoDispatchersAsync(
            DetectionProvider.Sqlite,
            output.WriteLine
        );
    }

    [Fact]
    public async Task SqliteALostClaimRaceChangesNothing()
    {
        await ProviderScenarios.ClaimRaceAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteTheNextDueTimeIsTheEarliestRetryOrLeaseExpiryAhead()
    {
        await ProviderScenarios.NextDueAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteSeverityCountersKeepCriticalAdmittedUnderALowFloodAcrossTwoStores()
    {
        await ProviderScenarios.FloodAsync(
            DetectionProvider.Sqlite,
            output.WriteLine
        );
    }

    [Fact]
    public async Task SqliteSourceAndPlacementCapsHoldAcrossTwoFlushingStores()
    {
        await ProviderScenarios.CapsAsync(
            DetectionProvider.Sqlite,
            output.WriteLine
        );
    }

    [Fact]
    public async Task SqliteCriticalIsFlushedBeforeALowBacklog()
    {
        await ProviderScenarios.CriticalFirstAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteConcurrentFlushesCountEveryHitOnTheSameMarkers()
    {
        await ProviderScenarios.MarkerHitsAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteRetentionPurgesBeyondOneBatchOfKeys()
    {
        await ProviderScenarios.RetentionAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteErasureWorksAcrossTagChunks()
    {
        await ProviderScenarios.ErasureAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteRegistryCasLetsExactlyOneWriterWin()
    {
        await ProviderScenarios.RegistryCasAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteSweepReadsKeysInChunksOfAThousand()
    {
        await ProviderScenarios.SweepChunksAsync(DetectionProvider.Sqlite);
    }

    [Fact]
    public async Task SqliteSweepMatchesSlotAndLegacySubjectTags()
    {
        await ProviderScenarios.SweepTagsAsync(DetectionProvider.Sqlite);
    }

    [System.Text.RegularExpressions.GeneratedRegex(
        "CREATE (?:UNIQUE )?INDEX [^\\r\\n;]+"
    )]
    private static partial System.Text.RegularExpressions.Regex IndexPattern();
}

public enum ProbeKey
{
    Text,
    UniqueId,
}

internal enum DetectionProvider
{
    Sqlite,
    Postgres,
}

// A throw-away database of one provider: a SQLite file, or a new database on
// the server TestServer names (DetectionProvider.Postgres means that server,
// which is PostgreSQL or, under TASSELLI_TEST_SQLSERVER, SQL Server).
internal sealed class ProviderDatabase<TContext>
    : IDbContextFactory<TContext>,
        IAsyncDisposable
    where TContext : DbContext
{
    private readonly DbContextOptions<TContext> _options;
    private readonly Func<DbContextOptions<TContext>, TContext> _create;
    private readonly DetectionProvider _kind;
    private readonly string _path = Path.Combine(
        Path.GetTempPath(),
        "tasselli-detect-" + Guid.NewGuid().ToString("N") + ".db"
    );

    public ProviderDatabase(
        DetectionProvider kind,
        Func<DbContextOptions<TContext>, TContext> create,
        Action<DbContextOptionsBuilder<TContext>>? customize = null
    )
    {
        _kind = kind;
        _create = create;
        var builder = new DbContextOptionsBuilder<TContext>();
        if (kind == DetectionProvider.Postgres)
        {
            TestServer.UseConnection(
                builder,
                TestServer.ConnectionString(
                    "tasselli_detect_" + Guid.NewGuid().ToString("N"),
                    pooling: false
                )
            );
        }
        else
        {
            builder.UseSqlite(
                "Data Source=" + _path + ";Pooling=False;Default Timeout=30"
            );
        }
        customize?.Invoke(builder);
        _options = builder.Options;
        using TContext context = CreateDbContext();
        try
        {
            context.Database.EnsureCreated();
        }
        catch
        {
            context.Database.EnsureDeleted();
            throw;
        }
    }

    public TContext CreateDbContext() => _create(_options);

    public async ValueTask DisposeAsync()
    {
        if (_kind == DetectionProvider.Postgres)
        {
            await using TContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
            return;
        }
        foreach (string file in new[] { _path, _path + "-wal", _path + "-shm" })
        {
            try
            {
                File.Delete(file);
            }
            catch (IOException)
            {
                // A leftover temp file is harmless.
            }
        }
    }
}

// Records the parameter count of every command that touches a table whose
// name starts with the given prefix, and the rows each non-query changed.
internal sealed class StatementRecorder(string tablePrefix)
    : DbCommandInterceptor
{
    private readonly ConcurrentQueue<int> _readers = new();
    private int _zeroRowUpdates;
    private int _updates;

    public int[] ReaderParameters => [.. _readers];

    public int MaxReaderParameters => _readers.IsEmpty ? 0 : _readers.Max();

    public int Updates => Volatile.Read(ref _updates);

    // Updates and deletes that matched no row: the lost races.
    public int ZeroRowUpdates => Volatile.Read(ref _zeroRowUpdates);

    public void Reset()
    {
        _readers.Clear();
        Volatile.Write(ref _updates, 0);
        Volatile.Write(ref _zeroRowUpdates, 0);
    }

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    )
    {
        if (command.CommandText.Contains(tablePrefix, StringComparison.Ordinal))
        {
            _readers.Enqueue(command.Parameters.Count);
        }
        return base.ReaderExecutingAsync(
            command,
            eventData,
            result,
            cancellationToken
        );
    }

    public override ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            command.CommandText.StartsWith("UPDATE", StringComparison.Ordinal)
            && command.CommandText.Contains(
                tablePrefix,
                StringComparison.Ordinal
            )
        )
        {
            Interlocked.Increment(ref _updates);
            if (result == 0)
            {
                Interlocked.Increment(ref _zeroRowUpdates);
            }
        }
        return base.NonQueryExecutedAsync(
            command,
            eventData,
            result,
            cancellationToken
        );
    }
}

// Product-shaped rows keyed by string, Guid and long, and one row with the
// four exclusion lists a statement can carry.
internal sealed class ProbeStringRow
{
    public string Id { get; set; } = "";
}

internal sealed class ProbeGuidRow
{
    public Guid Id { get; set; }
}

internal sealed class ProbeUserRow
{
    public string Id { get; set; } = "";
    public string Login { get; set; } = "";
    public string Selector { get; set; } = "";
    public string RecordKey { get; set; } = "";
}

internal sealed class ExclusionProbeContext(
    DbContextOptions<ExclusionProbeContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<ProbeStringRow>(entity =>
        {
            entity.ToTable("probe_string_rows");
            entity.HasKey(row => row.Id);
            entity
                .Property(row => row.Id)
                .HasMaxLength(64)
                .ValueGeneratedNever();
        });
        modelBuilder.Entity<ProbeGuidRow>(entity =>
        {
            entity.ToTable("probe_guid_rows");
            entity.HasKey(row => row.Id);
            entity.Property(row => row.Id).ValueGeneratedNever();
        });
        modelBuilder.Entity<ProbeUserRow>(entity =>
        {
            entity.ToTable("probe_user_rows");
            entity.HasKey(row => row.Id);
            entity
                .Property(row => row.Id)
                .HasMaxLength(64)
                .ValueGeneratedNever();
            entity.Property(row => row.Login).HasMaxLength(128);
            entity.Property(row => row.Selector).HasMaxLength(64);
            entity.Property(row => row.RecordKey).HasMaxLength(64);
        });
    }
}

// Builds decoy snapshots the way a catalog does and the values a product
// formats for each key type.
internal static class ExclusionProbe
{
    public const string Authority = "probe";

    // A decoy user id is a Guid; a Text product keeps it as "D" text.
    public static string UserId(int index) => GuidOf(index).ToString("D");

    public static Guid GuidOf(int index) =>
        new(index + 1, 7, 7, [1, 2, 3, 4, 5, 6, 7, 8]);

    public static string Login(int index) => $"decoy{index}@decoy.test";

    public static string Selector(int index) => "fab_decoy_" + index;

    public static string RecordKey(int index) => "rk-" + index;

    public static DecoyEntry Entry(
        ProbeKey key,
        string placement,
        int index,
        bool login = true,
        bool selector = true,
        bool record = true
    ) =>
        new(
            Guid.NewGuid(),
            DecoyKind.Account,
            placement,
            1,
            DetectionTestTime.Start
        )
        {
            UserId = GuidOf(index),
            Login = login ? Login(index) : null,
            CredentialSelector = selector ? Selector(index) : null,
            RecordKey = record ? RecordKey(index) : null,
        };

    public static DecoySnapshot Snapshot(
        int maxPerPlacement,
        int maxGlobal,
        IReadOnlyCollection<DecoyEntry> entries
    )
    {
        ImmutableArray<DecoySnapshot.Shard>.Builder shards =
            ImmutableArray.CreateBuilder<DecoySnapshot.Shard>();
        for (int id = 0; id < 64; id++)
        {
            shards.Add(
                new DecoySnapshot.Shard(
                    id,
                    "k",
                    1,
                    [.. entries.Where((_, index) => index % 64 == id)]
                )
            );
        }
        return DecoySnapshot.Build(
            shards.MoveToImmutable(),
            [Authority],
            maxPerPlacement,
            maxGlobal,
            1
        );
    }

    public static DecoyEntry[] Entries(
        ProbeKey key,
        int count,
        string placement = "tenant.a",
        bool login = true,
        bool selector = true,
        bool record = true
    ) =>
        [
            .. Enumerable
                .Range(0, count)
                .Select(index =>
                    Entry(key, placement, index, login, selector, record)
                ),
        ];

    // Seeds the decoys' rows and a few ordinary rows, so a filter that drops
    // too much or too little shows.
    public static async Task SeedAsync(
        ExclusionProbeContext context,
        ProbeKey key,
        int decoys,
        int ordinary
    )
    {
        for (int index = 0; index < decoys + ordinary; index++)
        {
            bool decoy = index < decoys;
            int value = decoy ? index : 1_000_000 + index;
            switch (key)
            {
                case ProbeKey.Text:
                    context.Add(new ProbeStringRow { Id = UserId(value) });
                    break;
                default:
                    context.Add(new ProbeGuidRow { Id = GuidOf(value) });
                    break;
            }
        }
        await context.SaveChangesAsync();
    }

    // The product query for one key type, as the guide shows it: parse once
    // with UserIdsAs, filter with !ids.Contains(row.Id).
    public static async Task<int> CountExcludingAsync(
        ExclusionProbeContext context,
        ProbeKey key,
        DecoyExclusions exclusions
    )
    {
        switch (key)
        {
            case ProbeKey.Text:
                ImmutableArray<string> strings = exclusions.UserIdsAs(value =>
                    value
                );
                return await context
                    .Set<ProbeStringRow>()
                    .Where(row => !strings.Contains(row.Id))
                    .CountAsync();
            default:
                ImmutableArray<Guid> guids = exclusions.UserIdsAs(Guid.Parse);
                return await context
                    .Set<ProbeGuidRow>()
                    .Where(row => !guids.Contains(row.Id))
                    .CountAsync();
        }
    }
}

// One definition of every provider scenario.
internal static class ProviderScenarios
{
    private const int SecurityLowCap = 60;

    private static readonly ProbeKey[] Keys =
    [
        ProbeKey.Text,
        ProbeKey.UniqueId,
    ];

    public static ProviderDatabase<ExclusionProbeContext> Probe(
        DetectionProvider kind,
        StatementRecorder? recorder = null
    ) =>
        new(
            kind,
            options => new ExclusionProbeContext(options),
            builder =>
            {
                if (recorder is not null)
                {
                    builder.AddInterceptors(recorder);
                }
            }
        );

    // ---- exclusion --------------------------------------------------------

    // At MaxPerPlacement: the placement holds exactly max decoys; every key
    // type returns the ordinary rows and none of the decoys.
    public static async Task PlacementExclusionAsync(
        DetectionProvider kind,
        int max
    )
    {
        foreach (ProbeKey key in Keys)
        {
            var recorder = new StatementRecorder("probe_");
            await using ProviderDatabase<ExclusionProbeContext> database =
                Probe(kind, recorder);
            await using (
                ExclusionProbeContext seed = database.CreateDbContext()
            )
            {
                await ExclusionProbe.SeedAsync(seed, key, max, 25);
            }
            DecoySnapshot snapshot = ExclusionProbe.Snapshot(
                max,
                1_500,
                ExclusionProbe.Entries(key, max)
            );
            DecoyExclusions exclusions = snapshot.GetExclusions("tenant.a");
            Assert.Equal(max, exclusions.UserIds.Length);

            await using ExclusionProbeContext context =
                database.CreateDbContext();
            recorder.Reset();
            Assert.Equal(
                25,
                await ExclusionProbe.CountExcludingAsync(
                    context,
                    key,
                    exclusions
                )
            );
            Assert.Single(recorder.ReaderParameters);
            Assert.True(
                recorder.MaxReaderParameters
                    <= DecoySnapshot.PaddedParameters(max),
                $"{key}: {recorder.MaxReaderParameters} parameters for {max} ids."
            );
        }
    }

    // At MaxGlobalExclusion: GetAllExclusions accepts a list whose padded size
    // is exactly the budget and the query still returns only ordinary rows.
    public static async Task GlobalExclusionAsync(
        DetectionProvider kind,
        int max
    )
    {
        foreach (ProbeKey key in Keys)
        {
            var recorder = new StatementRecorder("probe_");
            await using ProviderDatabase<ExclusionProbeContext> database =
                Probe(kind, recorder);
            await using (
                ExclusionProbeContext seed = database.CreateDbContext()
            )
            {
                await ExclusionProbe.SeedAsync(seed, key, max, 40);
            }
            // One list only (no login, selector or record key), at the budget.
            DecoySnapshot snapshot = ExclusionProbe.Snapshot(
                16,
                max,
                ExclusionProbe.Entries(
                    key,
                    max,
                    login: false,
                    selector: false,
                    record: false
                )
            );
            DecoyExclusions all = snapshot.GetAllExclusions();
            Assert.Equal(max, all.UserIds.Length);

            await using ExclusionProbeContext context =
                database.CreateDbContext();
            recorder.Reset();
            Assert.Equal(
                40,
                await ExclusionProbe.CountExcludingAsync(context, key, all)
            );
            Assert.True(
                recorder.MaxReaderParameters
                    <= DecoySnapshot.PaddedParameters(max),
                $"{key}: {recorder.MaxReaderParameters} parameters for {max} ids."
            );
        }
    }

    // The budget is the padded size, so one list over the budget refuses and
    // two lists share it.
    public static void GlobalBudgetBoundary(int max)
    {
        int single = max;
        Assert.Equal(single, DecoySnapshot.PaddedParameters(single));
        Assert.NotNull(Global(max, single, login: false).GetAllExclusions());
        Assert.Equal(
            DetectionErrors.ExclusionTooLarge,
            Assert
                .Throws<InvalidOperationException>(() =>
                    Global(max, single + 1, login: false).GetAllExclusions()
                )
                .Message
        );

        // Accounts carry a user id and a login: two lists of half the budget.
        int half = max / 2;
        Assert.Equal(half, DecoySnapshot.PaddedParameters(half));
        Assert.NotNull(Global(max, half, login: true).GetAllExclusions());
        Assert.Throws<InvalidOperationException>(() =>
            Global(max, half + 1, login: true).GetAllExclusions()
        );
    }

    public static DecoySnapshot Global(int max, int count, bool login) =>
        ExclusionProbe.Snapshot(
            16,
            max,
            ExclusionProbe.Entries(
                ProbeKey.Text,
                count,
                login: login,
                selector: false,
                record: false
            )
        );

    // The parameters one statement sends at the sizes where EF Core pads, so
    // the global budget counts what the provider emits. SQLite and SQL Server
    // pad the same way (DetectionSqlServerTests pins the second); PostgreSQL
    // sends one array parameter per list.
    public static async Task ExclusionParameterCountsAsync(
        DetectionProvider kind
    )
    {
        foreach (
            int n in new[]
            {
                1,
                5,
                6,
                10,
                11,
                200,
                201,
                250,
                251,
                1_000,
                1_001,
                1_500,
            }
        )
        {
            var recorder = new StatementRecorder("probe_");
            await using ProviderDatabase<ExclusionProbeContext> database =
                Probe(kind, recorder);
            await using ExclusionProbeContext context =
                database.CreateDbContext();
            DecoyExclusions all = ExclusionProbe
                .Snapshot(
                    16,
                    1_500,
                    ExclusionProbe.Entries(
                        ProbeKey.Text,
                        n,
                        login: false,
                        selector: false,
                        record: false
                    )
                )
                .GetAllExclusions();
            recorder.Reset();
            await ExclusionProbe.CountExcludingAsync(
                context,
                ProbeKey.Text,
                all
            );
            int sent = Assert.Single(recorder.ReaderParameters);
            if (kind == DetectionProvider.Postgres && !TestServer.UsesSqlServer)
            {
                Assert.Equal(1, sent);
            }
            else
            {
                Assert.Equal(DecoySnapshot.PaddedParameters(n), sent);
            }
        }
    }

    // The product writes the ImmutableArray call inline in the Where.
    public static async Task InlineImmutableArrayAsync(DetectionProvider kind)
    {
        await using ProviderDatabase<ExclusionProbeContext> database = Probe(
            kind
        );
        await using ExclusionProbeContext context = database.CreateDbContext();
        await ExclusionProbe.SeedAsync(context, ProbeKey.UniqueId, 30, 10);
        DecoyExclusions exclusions = ExclusionProbe
            .Snapshot(64, 1_000, ExclusionProbe.Entries(ProbeKey.UniqueId, 30))
            .GetExclusions("tenant.a");

        Assert.Equal(
            10,
            await context
                .Set<ProbeGuidRow>()
                .Where(row =>
                    !exclusions.UserIdsAs(Guid.Parse).Contains(row.Id)
                )
                .CountAsync()
        );

        // Two lists in one statement, user ids and logins.
        await context.AddRangeAsync(
            Enumerable
                .Range(0, 30)
                .Select(index => new ProbeUserRow
                {
                    Id = ExclusionProbe.UserId(index),
                    Login = ExclusionProbe.Login(index),
                })
        );
        await context.AddRangeAsync(
            new ProbeUserRow { Id = "real-1", Login = "real1@example.test" },
            new ProbeUserRow { Id = "real-2", Login = "real2@example.test" }
        );
        await context.SaveChangesAsync();
        DecoyExclusions strings = ExclusionProbe
            .Snapshot(64, 1_000, ExclusionProbe.Entries(ProbeKey.Text, 30))
            .GetExclusions("tenant.a");
        ImmutableArray<string> ids = strings.UserIds;
        ImmutableArray<string> logins = strings.Logins;
        string[] remaining = await context
            .Set<ProbeUserRow>()
            .Where(row => !ids.Contains(row.Id) && !logins.Contains(row.Login))
            .OrderBy(row => row.Id)
            .Select(row => row.Id)
            .ToArrayAsync();
        Assert.Equal(["real-1", "real-2"], remaining);
    }

    // ---- dispatcher -------------------------------------------------------

    public static async Task<(
        ProviderDatabase<SignalTestContext> Database,
        PlainDetectionCrypto Crypto,
        TestClock Clock,
        StatementRecorder Recorder
    )> DeliveryDatabaseAsync(DetectionProvider kind)
    {
        var recorder = new StatementRecorder("security_alert_deliveries");
        var database = new ProviderDatabase<SignalTestContext>(
            kind,
            options => new SignalTestContext(options),
            builder => builder.AddInterceptors(recorder)
        );
        await Task.CompletedTask;
        return (
            database,
            new PlainDetectionCrypto(),
            DetectionTestTime.Clock(),
            recorder
        );
    }

    public static async Task<Guid[]> SeedDeliveriesAsync(
        ProviderDatabase<SignalTestContext> database,
        PlainDetectionCrypto crypto,
        TestClock clock,
        string sink,
        int count
    )
    {
        var ids = new Guid[count];
        DateTimeOffset now = clock.GetUtcNow();
        long bucket = crypto.Bucket(now);
        await using SignalTestContext context = database.CreateDbContext();
        for (int index = 0; index < count; index++)
        {
            ids[index] = Guid.NewGuid();
            var alert = new SecurityAlert(
                Guid.NewGuid(),
                "rule.test",
                SecuritySeverity.High,
                now,
                now,
                1
            );
            context
                .Set<SecurityAlertDeliveryRecord>()
                .Add(
                    new SecurityAlertDeliveryRecord
                    {
                        Id = ids[index],
                        AlertId = alert.Id,
                        Sink = sink,
                        State = AlertDeliveryState.Pending,
                        DueUtcTicks = bucket,
                        Sealed = crypto.Seal(
                            DetectionTableNames.Deliveries,
                            ids[index],
                            new PlainAlertCodec().Encode(alert)
                        ),
                        CreatedBucket = bucket,
                    }
                );
        }
        await context.SaveChangesAsync();
        return ids;
    }

    public static SecurityAlertDispatcher<SignalTestContext> Dispatcher(
        ProviderDatabase<SignalTestContext> database,
        PlainDetectionCrypto crypto,
        TestClock clock,
        params ISecurityAlertSink[] sinks
    ) =>
        new(
            database,
            sinks,
            crypto,
            new PlainAlertCodec(),
            Options.Create(new DetectionOptions()),
            clock,
            NullLogger<SecurityAlertDispatcher<SignalTestContext>>.Instance
        );

    // Two dispatchers drain a few hundred rows at once on a frozen clock, so
    // no lease expires: each row is delivered by exactly one of them, once.
    public static async Task TwoDispatchersAsync(
        DetectionProvider kind,
        Action<string> report
    )
    {
        const int rows = 300;
        (
            ProviderDatabase<SignalTestContext> database,
            PlainDetectionCrypto crypto,
            TestClock clock,
            StatementRecorder recorder
        ) = await DeliveryDatabaseAsync(kind);
        await using ProviderDatabase<SignalTestContext> owned = database;
        var sink = new ConcurrentSink("sink-a")
        {
            Delay = TimeSpan.FromMilliseconds(3),
        };
        Guid[] ids = await SeedDeliveriesAsync(
            database,
            crypto,
            clock,
            "sink-a",
            rows
        );
        using SecurityAlertDispatcher<SignalTestContext> first = Dispatcher(
            database,
            crypto,
            clock,
            sink
        );
        using SecurityAlertDispatcher<SignalTestContext> second = Dispatcher(
            database,
            crypto,
            clock,
            sink
        );
        recorder.Reset();

        int[] claimed = await Task.WhenAll(Drain(first), Drain(second));

        // Every row is claimed once, so the two nodes' claims add up to the rows.
        // Both nodes took part, so the claims really overlapped.
        Assert.All(claimed, count => Assert.True(count > 0));
        Assert.Equal(rows, claimed.Sum());
        Assert.Equal(rows, sink.Attempts.Count);
        Assert.Equal(
            rows,
            sink.Attempts.Select(alert => alert.Id).Distinct().Count()
        );
        await using SignalTestContext verify = database.CreateDbContext();
        SecurityAlertDeliveryRecord[] stored = await verify
            .Set<SecurityAlertDeliveryRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(rows, stored.Length);
        Assert.All(stored, row =>
        {
            Assert.Equal(AlertDeliveryState.Delivered, row.State);
            Assert.Equal(1, row.Attempts);
            Assert.Null(row.LeaseToken);
        });
        Assert.Equal(ids.Order(), stored.Select(row => row.Id).Order());
        // Reported, not asserted: how many claim statements lost a race.
        report(
            $"{kind}: {recorder.Updates} delivery updates, {recorder.ZeroRowUpdates} matched no row."
        );

        static async Task<int> Drain(
            SecurityAlertDispatcher<SignalTestContext> node
        )
        {
            int total = 0;
            for (int idle = 0; idle < 3; )
            {
                int claimed = await node.DispatchOnceAsync();
                total += claimed;
                idle = claimed == 0 ? idle + 1 : 0;
            }
            return total;
        }
    }

    // Many claimers aim at the same rows in the same instant: for each row
    // exactly one wins, whatever the order.
    // Pending and leased rows on both sides of the asked time: a row already
    // due, which a pass could not claim, is not the next one.
    public static async Task NextDueAsync(DetectionProvider kind)
    {
        (
            ProviderDatabase<SignalTestContext> database,
            PlainDetectionCrypto crypto,
            TestClock clock,
            StatementRecorder _
        ) = await DeliveryDatabaseAsync(kind);
        await using ProviderDatabase<SignalTestContext> owned = database;
        long now = clock.GetUtcNow().UtcTicks;
        await using SignalTestContext context = database.CreateDbContext();
        DbSet<SecurityAlertDeliveryRecord> set =
            context.Set<SecurityAlertDeliveryRecord>();
        Task<long?> Next(long after) =>
            SecurityAlertDispatcher<SignalTestContext>.NextDueAsync(
                set,
                after,
                default
            );
        Assert.Null(await Next(now));

        Guid[] ids = await SeedDeliveriesAsync(
            database,
            crypto,
            clock,
            "sink-a",
            4
        );
        long second = TimeSpan.TicksPerSecond;
        await PendingAsync(ids[0], now - second);
        await PendingAsync(ids[1], now + 30 * second);
        await LeasedAsync(ids[2], now - second);
        await LeasedAsync(ids[3], now + 10 * second);

        Assert.Equal(now + 10 * second, await Next(now));
        Assert.Equal(now + 30 * second, await Next(now + 10 * second));
        Assert.Null(await Next(now + 30 * second));

        Task<int> PendingAsync(Guid id, long due) =>
            set.Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DueUtcTicks, due)
                );
        Task<int> LeasedAsync(Guid id, long until) =>
            set.Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            AlertDeliveryState.Leased
                        )
                        .SetProperty(
                            row => row.LeaseToken,
                            (Guid?)Guid.NewGuid()
                        )
                        .SetProperty(
                            row => row.LeaseExpiresUtcTicks,
                            (long?)until
                        )
                );
    }

    public static async Task ClaimRaceAsync(DetectionProvider kind)
    {
        const int rows = 40;
        const int claimers = 6;
        (
            ProviderDatabase<SignalTestContext> database,
            PlainDetectionCrypto crypto,
            TestClock clock,
            StatementRecorder _
        ) = await DeliveryDatabaseAsync(kind);
        await using ProviderDatabase<SignalTestContext> owned = database;
        Guid[] ids = await SeedDeliveriesAsync(
            database,
            crypto,
            clock,
            "sink-a",
            rows
        );
        long now = clock.GetUtcNow().UtcTicks;
        long until =
            now + SecurityAlertDispatcher<SignalTestContext>.Lease.Ticks;
        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        Guid[] tokens =
        [
            .. Enumerable.Range(0, claimers).Select(_ => Guid.NewGuid()),
        ];
        Task<int[]>[] claims =
        [
            .. tokens.Select(token =>
                Task.Run(async () =>
                {
                    await using SignalTestContext context =
                        database.CreateDbContext();
                    await gate.Task;
                    int[] wins = new int[rows];
                    for (int index = 0; index < rows; index++)
                    {
                        wins[index] =
                            await SecurityAlertDispatcher<SignalTestContext>.ClaimRowAsync(
                                context.Set<SecurityAlertDeliveryRecord>(),
                                ids[index],
                                now,
                                token,
                                until,
                                default
                            );
                    }
                    return wins;
                })
            ),
        ];
        gate.SetResult();
        int[][] won = await Task.WhenAll(claims);
        for (int index = 0; index < rows; index++)
        {
            Assert.Equal(1, won.Sum(claimer => claimer[index]));
        }
    }

    // ---- signal path ------------------------------------------------------

    // Proves the per-severity counters: the Low flood fills only the Low
    // counter row, so every Critical alert is still admitted and delivered.
    // It does not prove dispatch order; the dispatchers take rows by due time.
    // Two nodes flush a Low flood over 100 placements into the same Low
    // severity counter row while a Critical alert per placement is written
    // beside it; every Critical alert is stored, admitted and delivered.
    public static async Task FloodAsync(
        DetectionProvider kind,
        Action<string> report
    )
    {
        const int low = 10_000;
        const int placements = 100;
        await using var rig = new ProviderSignalRig(kind);
        rig.Clock.Advance(TimeSpan.FromMinutes(30));
        SignalNode a = rig.AddNode();
        SignalNode b = rig.AddNode();
        for (int index = 0; index < low; index++)
        {
            SignalNode node = index % 2 == 0 ? a : b;
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "flood.low",
                        SecuritySeverity.Low,
                        "ip:203.0.113." + index % 250 + "." + index / 250,
                        "p" + index % placements
                    )
                )
            );
        }
        // The same placements and sources the flood uses, one per placement.
        for (int index = 0; index < placements; index++)
        {
            SignalNode node = index % 2 == 0 ? b : a;
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "flood.critical",
                        SecuritySeverity.Critical,
                        "ip:203.0.113." + index % 250 + "." + index / 250,
                        "p" + index
                    )
                )
            );
        }

        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<int>[] flushes =
        [
            Task.Run(async () =>
            {
                await gate.Task;
                return await a.DrainAsync();
            }),
            Task.Run(async () =>
            {
                await gate.Task;
                return await b.DrainAsync();
            }),
        ];
        gate.SetResult();
        int written = (await Task.WhenAll(flushes)).Sum();
        report(
            $"{kind}: {written} signals written, {a.StoreRetries + b.StoreRetries} store retries, {a.Failures + b.Failures} flushes failed and were kept for the next loop."
        );
        Assert.Equal(low + placements, written);

        List<SecurityAlert> alerts = await rig.AlertsAsync();
        SecurityAlert[] lows =
        [
            .. alerts.Where(alert => alert.Rule == "flood.low"),
        ];
        SecurityAlert[] criticals =
        [
            .. alerts.Where(alert => alert.Rule == "flood.critical"),
        ];
        report(
            $"{kind}: {lows.Length} Low alerts admitted for a cap of {SecurityLowCap}, {criticals.Length} Critical."
        );
        // Soft across nodes: each admits up to the cap from the value it read.
        Assert.InRange(lows.Length, SecurityLowCap, 2 * SecurityLowCap);
        Assert.Equal(placements, criticals.Length);
        SecurityAlert[] summaries =
        [
            .. alerts.Where(alert =>
                alert.Rule == SecurityRules.AlertsSuppressed
            ),
        ];
        Assert.Equal(
            1,
            summaries.Count(alert => alert.Severity == SecuritySeverity.Low)
        );
        Assert.DoesNotContain(summaries, alert =>
            alert.Severity == SecuritySeverity.Critical
        );
        // No update is lost on the shared counter row: it equals the alerts
        // admitted under it.
        Assert.Equal(
            lows.Length,
            await rig.CapCountAsync("severity", "Low", null)
        );
        Assert.Equal(
            placements,
            await rig.CapCountAsync("severity", "Critical", null)
        );

        // Every alert is delivered, once, by two dispatchers.
        var sink = new ConcurrentSink(rig.Sinks[0].Name);
        using SecurityAlertDispatcher<SignalTestContext> first = rig.Dispatcher(
            sink
        );
        using SecurityAlertDispatcher<SignalTestContext> second =
            rig.Dispatcher(sink);
        await Task.WhenAll(DrainAll(first), DrainAll(second));
        SecurityAlertDeliveryRecord[] rows = [.. await rig.DeliveryRowsAsync()];
        Assert.All(rows, row =>
            Assert.Equal(AlertDeliveryState.Delivered, row.State)
        );
        HashSet<Guid> delivered = [.. sink.Attempts.Select(alert => alert.Id)];
        Assert.All(criticals, alert => Assert.Contains(alert.Id, delivered));
        Assert.Equal(rows.Length, sink.Attempts.Count);

        static async Task DrainAll(
            SecurityAlertDispatcher<SignalTestContext> node
        )
        {
            for (int idle = 0; idle < 3; )
            {
                idle = await node.DispatchOnceAsync() == 0 ? idle + 1 : 0;
            }
        }
    }

    // The source and placement caps under two flushing stores: one source
    // spread over 100 placements, and one placement hit from 1,000 sources.
    // Each cap admits its limit (soft across nodes: up to twice), a summary
    // alert stands for the rest, and the counter equals what was admitted.
    public static async Task CapsAsync(
        DetectionProvider kind,
        Action<string> report
    )
    {
        await using var rig = new ProviderSignalRig(kind);
        rig.Clock.Advance(TimeSpan.FromMinutes(30));
        SignalNode a = rig.AddNode();
        SignalNode b = rig.AddNode();
        for (int index = 0; index < 2_000; index++)
        {
            SignalNode node = index % 2 == 0 ? a : b;
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "cap.source",
                        SecuritySeverity.Medium,
                        "ip:10.0.0.1",
                        "p" + index % 100
                    )
                )
            );
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "cap.placement",
                        SecuritySeverity.High,
                        "ip:10.1." + index % 250 + "." + index / 250,
                        "hot"
                    )
                )
            );
        }

        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task<int>[] flushes =
        [
            Task.Run(async () =>
            {
                await gate.Task;
                return await a.DrainAsync();
            }),
            Task.Run(async () =>
            {
                await gate.Task;
                return await b.DrainAsync();
            }),
        ];
        gate.SetResult();
        Assert.Equal(4_000, (await Task.WhenAll(flushes)).Sum());

        List<SecurityAlert> alerts = await rig.AlertsAsync();
        int source = alerts.Count(alert => alert.Rule == "cap.source");
        int placement = alerts.Count(alert => alert.Rule == "cap.placement");
        report(
            $"{kind}: {source} alerts under the source cap of 20, {placement} under the placement cap of 50, {a.StoreRetries + b.StoreRetries} store retries."
        );
        Assert.InRange(source, 20, 40);
        Assert.InRange(placement, 50, 100);
        Assert.Equal(
            source,
            await rig.CapCountAsync("source", "Medium", "ip:10.0.0.1")
        );
        Assert.Equal(
            placement,
            await rig.CapCountAsync("placement", "High", "hot")
        );
        SecurityAlert[] summaries =
        [
            .. alerts.Where(alert =>
                alert.Rule == SecurityRules.AlertsSuppressed
            ),
        ];
        Assert.Contains(summaries, alert =>
            alert.Severity == SecuritySeverity.Medium
        );
        Assert.Contains(summaries, alert =>
            alert.Severity == SecuritySeverity.High
        );
        // One summary per hour, severity and cap class: the two floods and
        // their classes give exactly two.
        Assert.Equal(2, summaries.Length);
    }

    // The queue drains highest severity first, so a Critical signal written
    // behind a Low backlog is stored by the first flush.
    public static async Task CriticalFirstAsync(DetectionProvider kind)
    {
        await using var rig = new ProviderSignalRig(kind);
        SignalNode node = rig.AddNode();
        for (int index = 0; index < 3_000; index++)
        {
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "flood.low",
                        SecuritySeverity.Low,
                        "ip:198.51.100." + index % 250,
                        "p" + index % 100
                    )
                )
            );
        }
        for (int index = 0; index < 10; index++)
        {
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "flood.critical",
                        SecuritySeverity.Critical,
                        "ip:198.51.100." + index,
                        "p" + index
                    )
                )
            );
        }

        Assert.Equal(
            SecuritySignalWriter.FlushThreshold,
            await node.Flush.FlushOnceAsync()
        );

        List<SecurityAlert> alerts = await rig.AlertsAsync();
        Assert.Equal(10, alerts.Count(alert => alert.Rule == "flood.critical"));
        Assert.Equal(
            SecuritySignalWriter.FlushThreshold,
            (await rig.SignalRowsAsync()).Count
        );
    }

    // Four stores hit the same dedup markers from many batches at once. The
    // key that did not exist yet is created by one store and counted by the
    // rest; every hit is on the marker.
    public static async Task MarkerHitsAsync(DetectionProvider kind)
    {
        const int nodes = 4;
        const int keys = 5;
        const int rounds = 6;
        const int perRound = 7;
        await using var rig = new ProviderSignalRig(kind);
        rig.Clock.Advance(TimeSpan.FromMinutes(20));
        SignalNode[] stores =
        [
            .. Enumerable.Range(0, nodes).Select(_ => rig.AddNode()),
        ];

        var gate = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        Task[] writers =
        [
            .. stores.Select(node =>
                Task.Run(async () =>
                {
                    await gate.Task;
                    for (int round = 0; round < rounds; round++)
                    {
                        for (int key = 0; key < keys; key++)
                        {
                            for (int hit = 0; hit < perRound; hit++)
                            {
                                Assert.True(
                                    node.Writer.TryWrite(
                                        rig.Signal(
                                            "marker.test",
                                            SecuritySeverity.High,
                                            "ip:192.0.2." + key,
                                            "p" + key
                                        )
                                    )
                                );
                            }
                        }
                        await node.DrainAsync();
                    }
                })
            ),
        ];
        gate.SetResult();
        await Task.WhenAll(writers);

        int total = nodes * rounds * perRound;
        List<SecurityAlertMarkerRecord> markers = await rig.MarkersAsync();
        SecurityAlertMarkerRecord[] dedup =
        [
            .. markers.Where(marker => marker.AlertId is not null),
        ];
        Assert.Equal(keys, dedup.Length);
        Assert.All(dedup, marker =>
        {
            Assert.Equal(total, marker.Count);
            Assert.Equal(1, marker.DeliveredCount);
        });
        Assert.Equal(keys * total, (await rig.SignalRowsAsync()).Count);
        Assert.Equal(keys, (await rig.DeliveryRowsAsync()).Count);
    }

    // More expired rows than one delete batch, so the key lists reach the
    // batch size on the provider, and every table empties.
    public static async Task RetentionAsync(DetectionProvider kind)
    {
        await using var rig = new ProviderSignalRig(kind);
        SignalNode node = rig.AddNode();
        for (int index = 0; index < 1_200; index++)
        {
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "retention.test",
                        SecuritySeverity.High,
                        "ip:192.0.2." + index % 250 + "." + index / 250,
                        "p" + index % 100
                    )
                )
            );
        }
        await node.DrainAsync();
        Assert.Equal(1_200, (await rig.SignalRowsAsync()).Count);
        Assert.NotEmpty(await rig.MarkersAsync());
        Assert.NotEmpty(await rig.DeliveryRowsAsync());

        rig.Clock.Advance(
            rig.Options.SignalRetention
                + rig.Options.MaxDeliveryAge
                + TimeSpan.FromDays(3)
        );
        int deleted = await rig.PurgeAsync();

        Assert.True(deleted >= 1_200, $"{deleted} rows purged.");
        Assert.Empty(await rig.SignalRowsAsync());
        Assert.Empty(await rig.MarkersAsync());
        Assert.Empty(await rig.DeliveryRowsAsync());
    }

    // The subject's tags over the whole retention are queried in chunks of
    // 1,000 on the provider; a signal in the first and one in the last bucket
    // are both deleted, under slot and legacy tags.
    public static async Task ErasureAsync(DetectionProvider kind)
    {
        await using var rig = new ProviderSignalRig(kind);
        SignalNode node = rig.AddNode();
        var subject = new AuthenticationSubject(
            "fabricators",
            TestUserIds.Of("user-1")
        );
        string key = AuthenticationRules.SubjectKey(subject);
        DateTimeOffset now = rig.Clock.GetUtcNow();
        DateTimeOffset[] times =
        [
            now - TimeSpan.FromDays(175),
            now - TimeSpan.FromDays(90),
            now - TimeSpan.FromHours(3),
        ];
        foreach (DateTimeOffset at in times)
        {
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        "erase.test",
                        SecuritySeverity.High,
                        "ip:198.51.100.7",
                        "p1",
                        subject: key,
                        detail: "detail",
                        at: at
                    )
                )
            );
        }
        await node.DrainAsync();
        // The oldest and the newest row carry the slotless tag of 0.28, as
        // rows stored before the upgrade do.
        foreach (SecuritySignalRecord row in await rig.SignalRowsAsync())
        {
            var slotTags = new List<string>();
            SubjectTags.AddAll(slotTags, node.Crypto, key, row.HourBucket);
            Assert.Contains(row.SubjectTag!, slotTags[..^1]);
            if (row.HourBucket != node.Crypto.Bucket(times[1]))
            {
                await rig.SetSubjectTagAsync(row.Id, slotTags[^1]);
            }
        }

        SecuritySignalErasure erased = await rig.EraseAsync(subject);

        Assert.Equal(3, erased.Deleted);
        Assert.Equal(0, erased.Unreadable);
        Assert.Empty(await rig.SignalsAsync());
    }

    // ---- registry ---------------------------------------------------------

    // Writers CAS the same shard from the same version at once: one of them
    // lands and the rest see a lost race, whatever the provider.
    public static async Task RegistryCasAsync(DetectionProvider kind)
    {
        await using var database = new ProviderDatabase<RegistryContext>(
            kind,
            options => new RegistryContext(options)
        );
        ImmutableArray<byte> key = DetectionTestTime.Key(40);
        using var cipher = new DecoyRegistryCipher(key, []);
        var store = new EfDecoyRegistryStore<RegistryContext>(
            database,
            cipher,
            DetectionTestTime.Clock()
        );
        await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(_ => Task.Run(() => store.EnsureShardsAsync(default)))
        );
        await using (RegistryContext context = database.CreateDbContext())
        {
            Assert.Equal(
                64,
                await context.Set<DecoyRegistryShardRecord>().CountAsync()
            );
        }

        for (int round = 0; round < 10; round++)
        {
            RegistryShard row = (
                await store.ReadShardsAsync([5], default)
            ).Single();
            var gate = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            Task<bool>[] attempts =
            [
                .. Enumerable
                    .Range(0, 8)
                    .Select(writer =>
                        Task.Run(async () =>
                        {
                            RegistryShard next = Sealed(
                                cipher,
                                5,
                                row.Version + 1,
                                [
                                    RegistryFixture.Account(
                                        "tenant-race",
                                        $"u-{round}-{writer}"
                                    ),
                                ]
                            );
                            await gate.Task;
                            return await store.TryUpdateAsync(
                                next,
                                row.Version,
                                default
                            );
                        })
                    ),
            ];
            gate.SetResult();
            bool[] outcomes = await Task.WhenAll(attempts);
            Assert.Equal(1, outcomes.Count(won => won));
            RegistryShard after = (
                await store.ReadShardsAsync([5], default)
            ).Single();
            Assert.Equal(row.Version + 1, after.Version);
            // The stored row opens under its own version and holds one entry.
            Assert.Single(
                RegistryPlaintext.Decode(
                    cipher.Decrypt(
                        5,
                        after.KeyId,
                        after.Version,
                        after.Ciphertext
                    )
                )
            );
            // Reset the entry list for the next round without changing the
            // version rule: write an empty list at the next version.
            Assert.True(
                await store.TryUpdateAsync(
                    Sealed(cipher, 5, after.Version + 1, []),
                    after.Version,
                    default
                )
            );
        }
    }

    public static RegistryShard Sealed(
        DecoyRegistryCipher cipher,
        int shardId,
        long version,
        IEnumerable<DecoyEntry> entries
    ) =>
        new(
            shardId,
            cipher.CurrentKeyId,
            cipher.Encrypt(
                shardId,
                cipher.CurrentKeyId,
                version,
                RegistryPlaintext.Encode(entries)
            ),
            version
        );

    // ---- sweep ------------------------------------------------------------

    // 2,500 decoy keys are read in three chunks of at most 1,000 and the one
    // row of the last chunk is recovered.
    public static async Task SweepChunksAsync(DetectionProvider kind)
    {
        var counter = new StatementRecorder("authentication_audit");
        await using var identity =
            new ProviderDatabase<ProviderIdentityContext>(
                kind,
                options => new ProviderIdentityContext(options),
                builder => builder.AddInterceptors(counter)
            );
        await using var rig = new ProviderSignalRig(kind);
        SignalNode node = rig.AddNode();
        string[] names =
        [
            .. Enumerable.Range(0, 2_500).Select(index => "d" + index),
        ];
        DecoySnapshot snapshot = SweepSnapshot(names);
        DateTimeOffset at = rig.Clock.GetUtcNow() - TimeSpan.FromMinutes(10);
        await using (
            ProviderIdentityContext context = identity.CreateDbContext()
        )
        {
            context.Add(
                new AuthenticationAuditRecord
                {
                    Id = Guid.NewGuid(),
                    AuthorityHash = "hash",
                    AccountKey = AuthenticationRules.SubjectKey(
                        new(ExclusionProbe.Authority, TestUserIds.Of("d2400"))
                    ),
                    EventCode = "Authentication.PasswordRejected",
                    OccurredUtcTicks = at.UtcTicks,
                }
            );
            await context.SaveChangesAsync();
        }
        using var sweep = new DecoySweep<SignalTestContext>(
            new SingleIdentity(identity),
            () => snapshot,
            node.Crypto,
            node.SignalCodec,
            node.Writer,
            rig.Database,
            Options.Create(rig.Options),
            rig.Clock,
            NullLogger<DecoySweep<SignalTestContext>>.Instance
        );
        counter.Reset();

        Assert.Equal(1, await sweep.RunOnceAsync());

        // Three chunks, one page each.
        Assert.Equal(3, counter.ReaderParameters.Length);
        if (kind == DetectionProvider.Postgres && !TestServer.UsesSqlServer)
        {
            Assert.InRange(counter.MaxReaderParameters, 1, 10);
        }
        else
        {
            Assert.InRange(counter.MaxReaderParameters, 1_000, 1_010);
        }
        await node.DrainAsync();
        SecuritySignal signal = Assert.Single(await rig.SignalsAsync());
        Assert.Equal(SecurityRules.DecoyLoginAttempt, signal.Rule);
        Assert.Equal(at, signal.OccurredAt);
    }

    // Decoy attempts whose signals carry a slot tag or the slotless tag of
    // 0.28 are covered; only the attempt without a signal is recovered.
    public static async Task SweepTagsAsync(DetectionProvider kind)
    {
        await using var identity =
            new ProviderDatabase<ProviderIdentityContext>(
                kind,
                options => new ProviderIdentityContext(options)
            );
        await using var rig = new ProviderSignalRig(kind);
        SignalNode node = rig.AddNode();
        string[] names = ["d0", "d1", "d2"];
        DecoySnapshot snapshot = SweepSnapshot(names);
        DateTimeOffset at = rig.Clock.GetUtcNow() - TimeSpan.FromMinutes(10);
        string[] keys =
        [
            .. names.Select(name =>
                AuthenticationRules.SubjectKey(
                    new(ExclusionProbe.Authority, TestUserIds.Of(name))
                )
            ),
        ];
        await using (
            ProviderIdentityContext context = identity.CreateDbContext()
        )
        {
            foreach (string key in keys)
            {
                context.Add(
                    new AuthenticationAuditRecord
                    {
                        Id = Guid.NewGuid(),
                        AuthorityHash = "hash",
                        AccountKey = key,
                        EventCode = "Authentication.PasswordRejected",
                        OccurredUtcTicks = at.UtcTicks,
                    }
                );
            }
            await context.SaveChangesAsync();
        }
        foreach (string key in keys[..2])
        {
            Assert.True(
                node.Writer.TryWrite(
                    rig.Signal(
                        SecurityRules.DecoyLoginAttempt,
                        SecuritySeverity.High,
                        "ip:198.51.100.7",
                        "tenant.one",
                        subject: key,
                        at: at
                    )
                )
            );
        }
        await node.DrainAsync();
        long bucket = node.Crypto.Bucket(at);
        var tags = new List<string>();
        SubjectTags.AddAll(tags, node.Crypto, keys[1], bucket);
        SecuritySignalRecord legacy = (await rig.SignalRowsAsync()).Single(
            row => tags.Contains(row.SubjectTag!)
        );
        await rig.SetSubjectTagAsync(legacy.Id, tags[^1]);
        using var sweep = new DecoySweep<SignalTestContext>(
            new SingleIdentity(identity),
            () => snapshot,
            node.Crypto,
            node.SignalCodec,
            node.Writer,
            rig.Database,
            Options.Create(rig.Options),
            rig.Clock,
            NullLogger<DecoySweep<SignalTestContext>>.Instance
        );

        Assert.Equal(1, await sweep.RunOnceAsync());

        await node.DrainAsync();
        List<SecuritySignal> signals = await rig.SignalsAsync();
        Assert.Equal(3, signals.Count);
        Assert.Single(signals, signal => signal.SubjectKey == keys[2]);
    }

    public static DecoySnapshot SweepSnapshot(string[] names) =>
        ExclusionProbe.Snapshot(
            10,
            1_500,
            [
                .. names.Select(name => new DecoyEntry(
                    Guid.NewGuid(),
                    DecoyKind.Account,
                    "tenant.one",
                    1,
                    DateTimeOffset.UnixEpoch
                )
                {
                    UserId = TestUserIds.Of(name),
                    Login = name + "@decoy.example",
                }),
            ]
        );
}

internal sealed class ProviderIdentityContext(
    DbContextOptions<ProviderIdentityContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
}

// One identity database for every tenant, as SharedIdentityDatabases.
internal sealed class SingleIdentity(
    IDbContextFactory<ProviderIdentityContext> factory
) : IIdentityDatabases
{
    public async IAsyncEnumerable<string> TenantKeysAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        await Task.CompletedTask;
        yield return "";
    }

    public async ValueTask<DbContext> CreateAsync(
        string tenantKey,
        CancellationToken cancellationToken
    ) => await factory.CreateDbContextAsync(cancellationToken);

    public void Validate() { }
}

// Counts what a sink was asked to deliver, and can take time doing it so
// that claims overlap.
internal sealed class ConcurrentSink(string name) : ISecurityAlertSink
{
    public string Name { get; } = name;

    public TimeSpan Delay { get; init; }

    public ConcurrentQueue<SecurityAlert> Attempts { get; } = new();

    public async Task DeliverAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        Attempts.Enqueue(alert);
        if (Delay > TimeSpan.Zero)
        {
            await Task.Delay(Delay, cancellationToken);
        }
    }
}

// One flushing node of a fleet: its own queue, crypto, admission and store
// over the shared database.
internal sealed class SignalNode : IDisposable
{
    public CountingLogger<EfSignalStore<SignalTestContext>> StoreLog { get; } =
        new();

    // Attempts the store itself retried after the database refused a flush
    // (a lost insert race on a marker or a deadlock).
    public int StoreRetries => StoreLog.Warnings;

    public DetectionCrypto Crypto { get; }

    public SignalPlaintextCodec SignalCodec { get; } = new();

    public AlertPlaintextCodec AlertCodec { get; } = new();

    public SecuritySignalWriter Writer { get; }

    public EfSignalStore<SignalTestContext> Store { get; }

    public SignalFlushService Flush { get; }

    // Flush attempts the database refused (a lost insert race or a deadlock
    // that outlasted the store's own retries); the batch is kept and the
    // next attempt writes it, as the hosted loop does.
    public int Failures { get; private set; }

    public SignalNode(ProviderSignalRig rig)
    {
        Crypto = new DetectionCrypto(rig.Options.Key, rig.Options.BucketSize);
        IOptions<DetectionOptions> wrapped = Options.Create(rig.Options);
        Writer = new SecuritySignalWriter(wrapped);
        var admission = new AlertAdmission(
            Crypto,
            new DefaultAlertRouter(rig.Sinks),
            rig.Sinks,
            wrapped,
            NullLogger<AlertAdmission>.Instance
        );
        Store = new EfSignalStore<SignalTestContext>(
            rig.Database,
            Crypto,
            SignalCodec,
            AlertCodec,
            admission,
            wrapped,
            rig.Clock,
            StoreLog
        );
        Flush = new SignalFlushService(
            Writer,
            Store,
            wrapped,
            rig.Clock,
            rig.Sinks,
            NullLogger<SignalFlushService>.Instance
        );
    }

    public async Task<int> DrainAsync()
    {
        int written = 0;
        while (true)
        {
            try
            {
                int step = await Flush.FlushOnceAsync();
                if (step == 0)
                {
                    return written;
                }
                written += step;
            }
            catch (Exception error)
                when (error is DbException or DbUpdateException)
            {
                Failures++;
                if (Failures >= 20)
                {
                    throw;
                }
            }
        }
    }

    public void Dispose()
    {
        Flush.Dispose();
        Crypto.Dispose();
    }
}

// The alert tables over one provider with a shared clock, and the readers
// the scenarios assert with.
internal sealed class ProviderSignalRig : IAsyncDisposable
{
    private readonly List<SignalNode> _nodes = [];

    public DetectionOptions Options { get; }

    public NamedSink[] Sinks { get; }

    public TestClock Clock { get; } = DetectionTestTime.Clock();

    public ProviderDatabase<SignalTestContext> Database { get; }

    public long Hour => AlertKeys.HourStart(Clock.GetUtcNow().UtcTicks);

    public ProviderSignalRig(DetectionProvider kind)
    {
        Options = new DetectionOptions { Key = DetectionTestTime.Key(1) };
        Sinks = [new NamedSink("sink-a")];
        Database = new ProviderDatabase<SignalTestContext>(
            kind,
            options => new SignalTestContext(options)
        );
    }

    public SignalNode AddNode()
    {
        var node = new SignalNode(this);
        _nodes.Add(node);
        return node;
    }

    public SecuritySignal Signal(
        string rule,
        SecuritySeverity severity,
        string? source,
        string? placement,
        string? subject = null,
        string? detail = null,
        DateTimeOffset? at = null
    ) =>
        new(Guid.NewGuid(), rule, severity, at ?? Clock.GetUtcNow())
        {
            SourcePartition = source,
            PlacementKey = placement,
            SubjectKey = subject,
            Detail = detail,
        };

    public SecurityAlertDispatcher<SignalTestContext> Dispatcher(
        params ISecurityAlertSink[] sinks
    ) =>
        new(
            Database,
            sinks,
            _nodes[0].Crypto,
            _nodes[0].AlertCodec,
            Microsoft.Extensions.Options.Options.Create(Options),
            Clock,
            NullLogger<SecurityAlertDispatcher<SignalTestContext>>.Instance
        );

    public async Task<int> PurgeAsync()
    {
        using var retention = new SignalRetentionService<SignalTestContext>(
            Database,
            Microsoft.Extensions.Options.Options.Create(Options),
            Clock,
            NullLogger<SignalRetentionService<SignalTestContext>>.Instance
        );
        return await retention.PurgeOnceAsync();
    }

    public Task<SecuritySignalErasure> EraseAsync(
        AuthenticationSubject subject
    ) =>
        new EfSecuritySignalEraser<SignalTestContext>(
            Database,
            _nodes[0].Crypto,
            _nodes[0].SignalCodec,
            _nodes[0].AlertCodec,
            Microsoft.Extensions.Options.Options.Create(Options),
            Clock
        ).EraseSubjectAsync(subject, [], default);

    // Rewrites a stored row's subject tag, as a row stored by 0.28.
    public async Task SetSubjectTagAsync(Guid id, string tag)
    {
        await using SignalTestContext context = Database.CreateDbContext();
        await context
            .Set<SecuritySignalRecord>()
            .Where(row => row.Id == id)
            .ExecuteUpdateAsync(update =>
                update.SetProperty(row => row.SubjectTag, tag)
            );
    }

    public async Task<List<SecuritySignalRecord>> SignalRowsAsync()
    {
        await using SignalTestContext context = Database.CreateDbContext();
        return await context
            .Set<SecuritySignalRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SecurityAlertMarkerRecord>> MarkersAsync()
    {
        await using SignalTestContext context = Database.CreateDbContext();
        return await context
            .Set<SecurityAlertMarkerRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SecurityAlertDeliveryRecord>> DeliveryRowsAsync()
    {
        await using SignalTestContext context = Database.CreateDbContext();
        return await context
            .Set<SecurityAlertDeliveryRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SecuritySignal>> SignalsAsync() =>
        [
            .. (await SignalRowsAsync()).Select(row =>
                _nodes[0]
                    .SignalCodec.Decode(
                        _nodes[0]
                            .Crypto.Unseal(
                                DetectionTableNames.Signals,
                                row.Id,
                                row.Sealed
                            )
                    )
            ),
        ];

    public async Task<List<SecurityAlert>> AlertsAsync() =>
        [
            .. (await DeliveryRowsAsync()).Select(row =>
                _nodes[0]
                    .AlertCodec.Decode(
                        _nodes[0]
                            .Crypto.Unseal(
                                DetectionTableNames.Deliveries,
                                row.Id,
                                row.Sealed
                            )
                    )
            ),
        ];

    // The counter of one cap class in the current hour.
    public async Task<int?> CapCountAsync(
        string capClass,
        string? severity,
        string? value
    )
    {
        string key = severity is null
            ? _nodes[0].Crypto.MarkerKey("cap", [capClass, value!], Hour)
            : _nodes[0]
                .Crypto.MarkerKey("cap", [capClass, severity, value!], Hour);
        return (await MarkersAsync())
            .Where(marker => marker.Key == key)
            .Select(marker => (int?)marker.Count)
            .SingleOrDefault();
    }

    public async ValueTask DisposeAsync()
    {
        foreach (SignalNode node in _nodes)
        {
            node.Dispose();
        }
        await Database.DisposeAsync();
    }
}
