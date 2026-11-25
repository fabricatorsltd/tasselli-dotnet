using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data;
using System.Data.Common;
using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.Crypto;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;
using Tasselli.Detection.Signals;
using Xunit.Abstractions;

namespace Tasselli.Integrations.Tests;

// No SQL Server is started: these tests generate the DDL, count the
// parameters EF Core 10 sends for every Contains the detection stores
// run, and read the SQL of the store commands, with connection opening and
// execution suppressed (as SqlServerStoreTests does). A live server is not
// available, so isolation, locking and the timing of the claim statements are
// not exercised here; PostgreSQL carries that (DetectionPostgresTests).
public sealed partial class DetectionSqlServerTests(ITestOutputHelper output)
{
    private const int StatementLimit = 2_100;

    // The parameters EF Core 10 emits for a list, at the sizes where it pads,
    // are exactly what DecoySnapshot.PaddedParameters counts.
    [Fact]
    public void SqlServerContainsParametersEqualThePaddedSizeAtEveryBoundary()
    {
        foreach (
            int n in new[]
            {
                1,
                2,
                5,
                6,
                9,
                10,
                11,
                199,
                200,
                201,
                249,
                250,
                251,
                999,
                1_000,
                1_001,
                1_099,
                1_100,
                1_101,
                1_500,
            }
        )
        {
            var suppressor = new SqlServerSuppressor();
            using ExclusionProbeContext context = Probe(suppressor);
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
            IQueryable query = Query(context, ProbeKey.Text, all);

            int declared = Declares(query.ToQueryString());
            Run(query);

            int sent = Assert.Single(suppressor.Statements).Parameters;
            Assert.Equal(sent, declared);
            Assert.Equal(DecoySnapshot.PaddedParameters(n), sent);
            Assert.True(sent < StatementLimit);
        }
    }

    [Theory]
    [InlineData(ProbeKey.Text, 16)]
    [InlineData(ProbeKey.UniqueId, 16)]
    [InlineData(ProbeKey.Number, 16)]
    [InlineData(ProbeKey.Text, 64)]
    [InlineData(ProbeKey.UniqueId, 64)]
    [InlineData(ProbeKey.Number, 64)]
    public void SqlServerExclusionAtMaxPerPlacementStaysFarBelowTheLimit(
        ProbeKey key,
        int max
    )
    {
        var suppressor = new SqlServerSuppressor();
        using ExclusionProbeContext context = Probe(suppressor);
        DecoyExclusions exclusions = ExclusionProbe
            .Snapshot(max, 1_500, ExclusionProbe.Entries(key, max))
            .GetExclusions("tenant.a");
        Assert.Equal(max, exclusions.UserIds.Length);
        IQueryable query = Query(context, key, exclusions);

        string sql = query.ToQueryString();
        Run(query);

        Assert.DoesNotContain(
            "OPENJSON",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.Contains(
            key switch
            {
                ProbeKey.UniqueId => "uniqueidentifier",
                ProbeKey.Number => "bigint",
                _ => "nvarchar",
            },
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        int sent = Assert.Single(suppressor.Statements).Parameters;
        Assert.Equal(Declares(sql), sent);
        Assert.Equal(DecoySnapshot.PaddedParameters(max), sent);
        Assert.True(sent < StatementLimit / 10);
    }

    // At the global budget a single list, two lists and four lists in one
    // statement all stay inside the limit with a wide margin: GetAllExclusions
    // refuses past the budget, so the largest accepted statement is the one
    // measured.
    [Theory]
    [InlineData(ProbeKey.Text, 1_000)]
    [InlineData(ProbeKey.UniqueId, 1_000)]
    [InlineData(ProbeKey.Number, 1_000)]
    [InlineData(ProbeKey.Text, 1_500)]
    [InlineData(ProbeKey.UniqueId, 1_500)]
    [InlineData(ProbeKey.Number, 1_500)]
    public void SqlServerExclusionAtMaxGlobalExclusionStaysBelowTheLimit(
        ProbeKey key,
        int max
    )
    {
        var suppressor = new SqlServerSuppressor();
        using ExclusionProbeContext context = Probe(suppressor);
        DecoyExclusions single = ExclusionProbe
            .Snapshot(
                16,
                max,
                ExclusionProbe.Entries(
                    key,
                    max,
                    login: false,
                    selector: false,
                    record: false
                )
            )
            .GetAllExclusions();
        Assert.Equal(max, single.UserIds.Length);
        IQueryable query = Query(context, key, single);
        string sql = query.ToQueryString();
        Run(query);
        Assert.DoesNotContain(
            "OPENJSON",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        int sent = Assert.Single(suppressor.Statements).Parameters;
        Assert.Equal(Declares(sql), sent);
        Assert.Equal(max, sent);
        Assert.True(sent <= max && sent + 500 <= StatementLimit);
    }

    [Theory]
    [InlineData(1_000)]
    [InlineData(1_500)]
    public void SqlServerFourListsInOneStatementStayWithinTheBudget(int max)
    {
        // The largest list size whose four padded lists still fit the budget.
        int per = Enumerable
            .Range(1, max)
            .Last(n => 4 * DecoySnapshot.PaddedParameters(n) <= max);
        DecoySnapshot snapshot = ExclusionProbe.Snapshot(
            16,
            max,
            ExclusionProbe.Entries(ProbeKey.Text, per)
        );
        DecoyExclusions all = snapshot.GetAllExclusions();
        Assert.Equal(per, all.UserIds.Length);
        Assert.Equal(per, all.Logins.Length);
        Assert.Equal(per, all.CredentialSelectors.Length);
        Assert.Equal(per, all.RecordKeys.Length);
        Assert.Throws<InvalidOperationException>(() =>
            ExclusionProbe
                .Snapshot(
                    16,
                    max,
                    ExclusionProbe.Entries(ProbeKey.Text, per + 1)
                )
                .GetAllExclusions()
        );

        var suppressor = new SqlServerSuppressor();
        using ExclusionProbeContext context = Probe(suppressor);
        ImmutableArray<string> ids = all.UserIds;
        ImmutableArray<string> logins = all.Logins;
        ImmutableArray<string> selectors = all.CredentialSelectors;
        ImmutableArray<string> keys = all.RecordKeys;
        IQueryable<ProbeUserRow> query = context
            .Set<ProbeUserRow>()
            .Where(row =>
                !ids.Contains(row.Id)
                && !logins.Contains(row.Login)
                && !selectors.Contains(row.Selector)
                && !keys.Contains(row.RecordKey)
            );
        string sql = query.ToQueryString();
        Run(query);

        int sent = Assert.Single(suppressor.Statements).Parameters;
        Assert.Equal(Declares(sql), sent);
        Assert.Equal(4 * DecoySnapshot.PaddedParameters(per), sent);
        Assert.True(sent <= max);
        Assert.True(sent + 500 <= StatementLimit);
    }

    // Two lists of half the budget in one statement: the shape of a product
    // that filters by user id and login.
    [Fact]
    public void SqlServerTwoListsAtTheLargestBudgetFitTheLimit()
    {
        const int max = 1_500;
        DecoyExclusions all = ExclusionProbe
            .Snapshot(
                16,
                max,
                ExclusionProbe.Entries(
                    ProbeKey.Text,
                    max / 2,
                    selector: false,
                    record: false
                )
            )
            .GetAllExclusions();
        var suppressor = new SqlServerSuppressor();
        using ExclusionProbeContext context = Probe(suppressor);
        ImmutableArray<string> ids = all.UserIds;
        ImmutableArray<string> logins = all.Logins;
        IQueryable<ProbeUserRow> query = context
            .Set<ProbeUserRow>()
            .Where(row => !ids.Contains(row.Id) && !logins.Contains(row.Login));
        Run(query);

        int sent = Assert.Single(suppressor.Statements).Parameters;
        Assert.Equal(max, sent);
        Assert.True(sent + 500 <= StatementLimit);
    }

    // The product writes the ImmutableArray call inline; the translation is
    // the same.
    [Fact]
    public void SqlServerInlineImmutableArrayTranslatesToScalarParameters()
    {
        var suppressor = new SqlServerSuppressor();
        using ExclusionProbeContext context = Probe(suppressor);
        DecoyExclusions exclusions = ExclusionProbe
            .Snapshot(64, 1_000, ExclusionProbe.Entries(ProbeKey.UniqueId, 30))
            .GetExclusions("tenant.a");
        IQueryable<ProbeGuidRow> query = context
            .Set<ProbeGuidRow>()
            .Where(row => !exclusions.UserIdsAs(Guid.Parse).Contains(row.Id));

        string sql = query.ToQueryString();
        Run(query);

        Assert.DoesNotContain(
            "OPENJSON",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.Equal(
            DecoySnapshot.PaddedParameters(30),
            Assert.Single(suppressor.Statements).Parameters
        );
    }

    [Fact]
    public void SqlServerMigrationCreatesTheFourDetectionTablesWithTheDesignTypes()
    {
        string sql = DdlProbe.Ddl<DetectionDdlContext>(options =>
            options.UseSqlServer(
                "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
            )
        );

        string registry = DdlProbe.Table(
            sql,
            "[detect].[security_decoy_registry]"
        );
        Assert.Contains(
            "[ShardId] int NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[KeyId] nvarchar(64) NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Ciphertext] varbinary(max) NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Version] bigint NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[UpdatedUtcTicks] bigint NOT NULL",
            registry,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PRIMARY KEY ([ShardId])",
            registry,
            StringComparison.Ordinal
        );

        string signals = DdlProbe.Table(sql, "[detect].[security_signals]");
        Assert.Contains(
            "[Id] uniqueidentifier NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[HourBucket] bigint NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[SubjectTag] nvarchar(64) NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[PlacementTag] nvarchar(64) NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Sealed] varbinary(1052) NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[DrillRunId] uniqueidentifier NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ExpiresBucket] bigint NOT NULL",
            signals,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PRIMARY KEY ([Id])",
            signals,
            StringComparison.Ordinal
        );

        string markers = DdlProbe.Table(
            sql,
            "[detect].[security_alert_markers]"
        );
        Assert.Contains(
            "[Key] nvarchar(64) NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[AlertId] uniqueidentifier NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Count] int NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[DeliveredCount] int NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[WindowEndBucket] bigint NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[ExpiresBucket] bigint NOT NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[DrillRunId] uniqueidentifier NULL",
            markers,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PRIMARY KEY ([Key])",
            markers,
            StringComparison.Ordinal
        );

        string deliveries = DdlProbe.Table(
            sql,
            "[detect].[security_alert_deliveries]"
        );
        Assert.Contains(
            "[Id] uniqueidentifier NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[AlertId] uniqueidentifier NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Sink] nvarchar(64) NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[State] int NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Attempts] int NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[DueUtcTicks] bigint NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LeaseToken] uniqueidentifier NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LeaseExpiresUtcTicks] bigint NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LastStatusCode] int NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LastFailure] int NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[Sealed] varbinary(4124) NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[CreatedBucket] bigint NOT NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[CompletedBucket] bigint NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[DrillRunId] uniqueidentifier NULL",
            deliveries,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PRIMARY KEY ([Id])",
            deliveries,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void SqlServerMigrationCreatesTheDesignIndexesAndNoFilterDefaultOrCheck()
    {
        string sql = DdlProbe.Ddl<DetectionDdlContext>(options =>
            options.UseSqlServer(
                "Server=sqlserver.invalid;Database=tasselli;Encrypt=True"
            )
        );

        string[] indexes =
        [
            .. IndexPattern().Matches(sql).Select(match => match.Value),
        ];
        string[] expected =
        [
            "ON [detect].[security_signals] ([HourBucket])",
            "ON [detect].[security_signals] ([ExpiresBucket])",
            "ON [detect].[security_signals] ([SubjectTag], [HourBucket])",
            "ON [detect].[security_signals] ([DrillRunId])",
            "ON [detect].[security_alert_markers] ([WindowEndBucket])",
            "ON [detect].[security_alert_markers] ([ExpiresBucket])",
            "ON [detect].[security_alert_markers] ([DrillRunId])",
            "ON [detect].[security_alert_deliveries] ([State], [DueUtcTicks])",
            "ON [detect].[security_alert_deliveries] ([State], [LeaseExpiresUtcTicks])",
            "ON [detect].[security_alert_deliveries] ([DrillRunId])",
        ];
        foreach (string index in expected)
        {
            Assert.Contains(indexes, created =>
                created.Contains(index, StringComparison.Ordinal)
            );
        }
        Assert.Equal(expected.Length, indexes.Length);
        Assert.All(indexes, index =>
        {
            Assert.DoesNotContain(
                "WHERE",
                index,
                StringComparison.OrdinalIgnoreCase
            );
            Assert.DoesNotContain(
                "UNIQUE",
                index,
                StringComparison.OrdinalIgnoreCase
            );
        });
        Assert.DoesNotContain(
            "DEFAULT",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain("CHECK", sql, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(
            "FOREIGN KEY",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            "IDENTITY",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.DoesNotContain(
            "rowversion",
            sql,
            StringComparison.OrdinalIgnoreCase
        );
    }

    [Fact]
    public async Task SqlServerRegistryCasIsOneConditionalUpdateOnShardAndVersion()
    {
        var suppressor = new SqlServerSuppressor();
        ImmutableArray<byte> key = DetectionTestTime.Key(40);
        using var cipher = new DecoyRegistryCipher(key, []);
        var store = new EfDecoyRegistryStore<RegistryContext>(
            new SuppressedFactory<RegistryContext>(
                options => new RegistryContext(options),
                suppressor
            ),
            cipher,
            DetectionTestTime.Clock()
        );
        RegistryShard shard = new(
            3,
            cipher.CurrentKeyId,
            cipher.Encrypt(
                3,
                cipher.CurrentKeyId,
                8,
                RegistryPlaintext.Encode([])
            ),
            8
        );

        Assert.True(await store.TryUpdateAsync(shard, 7, default));
        await store.ReadShardsAsync([.. Enumerable.Range(0, 64)], default);

        Assert.Equal(2, suppressor.Statements.Count);
        string update = suppressor.Statements.First().Text;
        Assert.StartsWith("UPDATE", update, StringComparison.Ordinal);
        Assert.Contains(
            "[security_decoy_registry]",
            update,
            StringComparison.Ordinal
        );
        Assert.Contains("[ShardId] = @", update, StringComparison.Ordinal);
        Assert.Contains("[Version] = @", update, StringComparison.Ordinal);
        Assert.Contains("SET", update, StringComparison.Ordinal);
        // Shard, expected version, key id, ciphertext, new version and time.
        Assert.Equal(6, suppressor.Statements.First().Parameters);
        Statement read = suppressor.Statements.Last();
        Assert.DoesNotContain(
            "OPENJSON",
            read.Text,
            StringComparison.OrdinalIgnoreCase
        );
        Assert.Equal(DecoySnapshot.PaddedParameters(64), read.Parameters);
    }

    [Fact]
    public async Task SqlServerDeliveryClaimIsOneStatePredicatedUpdateKeyedByTheRowId()
    {
        var suppressor = new SqlServerSuppressor();
        using var context = new SignalTestContext(
            new DbContextOptionsBuilder<SignalTestContext>()
                .UseSqlServer(SqlServerSuppressor.Connection)
                .AddInterceptors(suppressor)
                .Options
        );
        long now = DetectionTestTime.Start.UtcTicks;

        int claimed =
            await SecurityAlertDispatcher<SignalTestContext>.ClaimRowAsync(
                context.Set<SecurityAlertDeliveryRecord>(),
                Guid.NewGuid(),
                now,
                Guid.NewGuid(),
                now + SecurityAlertDispatcher<SignalTestContext>.Lease.Ticks,
                default
            );

        Assert.Equal(1, claimed);
        Statement claim = Assert.Single(suppressor.Statements);
        Assert.StartsWith("UPDATE", claim.Text, StringComparison.Ordinal);
        Assert.Contains(
            "[security_alert_deliveries]",
            claim.Text,
            StringComparison.Ordinal
        );
        Assert.Contains("[Id] = @", claim.Text, StringComparison.Ordinal);
        Assert.Contains("[State] = ", claim.Text, StringComparison.Ordinal);
        Assert.Contains(
            "[DueUtcTicks] <= @",
            claim.Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LeaseExpiresUtcTicks] <= @",
            claim.Text,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "[LeaseToken] = @",
            claim.Text,
            StringComparison.Ordinal
        );
    }

    // 500 expired keys per delete batch: the delete lists them, below the limit.
    [Fact]
    public async Task SqlServerRetentionDeletesInBatchesOfFiveHundredKeys()
    {
        var suppressor = new SqlServerSuppressor
        {
            Responder = (command, call) =>
                command.CommandText.Contains(
                    "[security_signals]",
                    StringComparison.Ordinal
                )
                && call == 0
                    ? Guids(500)
                    : null,
        };
        var factory = new SuppressedFactory<SignalTestContext>(
            options => new SignalTestContext(options),
            suppressor
        );
        using var retention = new SignalRetentionService<SignalTestContext>(
            factory,
            Options.Create(new DetectionOptions()),
            DetectionTestTime.Clock(),
            NullLogger<SignalRetentionService<SignalTestContext>>.Instance
        );

        await retention.PurgeOnceAsync();

        Statement delete = Assert.Single(suppressor.Statements, statement =>
            statement.Text.StartsWith("DELETE", StringComparison.Ordinal)
            && statement.Text.Contains(
                "[security_signals]",
                StringComparison.Ordinal
            )
        );
        output.WriteLine(
            $"SqlServer: retention delete of 500 keys sends {delete.Parameters} parameters."
        );
        Assert.Equal(
            DecoySnapshot.PaddedParameters(500) + 1,
            delete.Parameters
        );
        Assert.True(delete.Parameters < StatementLimit);
        Assert.DoesNotContain(
            "OPENJSON",
            delete.Text,
            StringComparison.OrdinalIgnoreCase
        );
    }

    // The subject's tags over the whole retention are read in chunks of at
    // most 1,000.
    [Fact]
    public async Task SqlServerErasureReadsTagsInChunksOfAThousand()
    {
        var suppressor = new SqlServerSuppressor();
        var factory = new SuppressedFactory<SignalTestContext>(
            options => new SignalTestContext(options),
            suppressor
        );
        var options = new DetectionOptions { Key = DetectionTestTime.Key(1) };
        using var crypto = new DetectionCrypto(options.Key, options.BucketSize);
        var eraser = new EfSecuritySignalEraser<SignalTestContext>(
            factory,
            crypto,
            new SignalPlaintextCodec(),
            new AlertPlaintextCodec(),
            Options.Create(options),
            DetectionTestTime.Clock()
        );

        await eraser.EraseSubjectAsync(new("fabricators", "user-1"), default);

        Statement[] reads =
        [
            .. suppressor.Statements.Where(statement =>
                statement.Text.Contains(
                    "[SubjectTag]",
                    StringComparison.Ordinal
                )
            ),
        ];
        output.WriteLine(
            $"SqlServer: erasure sends {reads.Length} tag reads of at most {reads.Max(read => read.Parameters)} parameters."
        );
        // 180 days of hourly buckets, a bucket either side: 4,322 buckets
        // of 9 tags (8 slots and the slotless one), 111 buckets per read.
        Assert.Equal(39, reads.Length);
        Assert.All(reads, read =>
        {
            Assert.InRange(read.Parameters, 1, 1_000 + 10);
            Assert.True(read.Parameters < StatementLimit);
        });
        Assert.InRange(
            reads.Max(read => read.Parameters),
            SubjectTags.PerBucket * 111,
            SubjectTags.PerBucket * 111 + 10
        );
    }

    // 2,500 keys are read in three chunks of at most 1,000; the page that
    // returns 250 rows near hour boundaries is matched in groups of 55 rows,
    // each lookup carrying 2 buckets of 9 tags per row (990 tags) and 110
    // buckets, the widest statement the sweep sends.
    [Fact]
    public async Task SqlServerSweepKeepsEveryStatementBelowTheLimit()
    {
        const int rows = 250;
        var audit = new SqlServerSuppressor();
        var signals = new SqlServerSuppressor();
        string[] names = [.. Enumerable.Range(0, 2_500).Select(i => "d" + i)];
        DecoySnapshot snapshot = ProviderScenarios.SweepSnapshot(names);
        DateTimeOffset now = DetectionTestTime.Start;
        // One row per account, one second after an hour boundary three hours
        // apart, so each row asks for its bucket and the one before it.
        long hour = AlertKeys.HourStart(now.UtcTicks);
#pragma warning disable CA2000 // the reader owns the table until the statement ends
        var table = new DataTable();
#pragma warning restore CA2000
        table.Columns.Add("Id", typeof(Guid));
        table.Columns.Add("AccountKey", typeof(string));
        table.Columns.Add("OccurredUtcTicks", typeof(long));
        for (int i = 0; i < rows; i++)
        {
            table.Rows.Add(
                Guid.NewGuid(),
                AuthenticationRules.SubjectKey(
                    new(ExclusionProbe.Authority, names[i])
                ),
                hour
                    - (i + 1) * 3 * TimeSpan.TicksPerHour
                    + TimeSpan.TicksPerSecond
            );
        }
        int served = 0;
        audit.Responder = (_, _) =>
            Interlocked.Increment(ref served) == 1 ? table : null;
        var detection = new DetectionOptions { Key = DetectionTestTime.Key(1) };
        using var crypto = new DetectionCrypto(
            detection.Key,
            detection.BucketSize
        );
        var writer = new SecuritySignalWriter(Options.Create(detection));
        using var sweep = new DecoySweep<SignalTestContext>(
            new SingleIdentity(
                new SuppressedFactory<ProviderIdentityContext>(
                    options => new ProviderIdentityContext(options),
                    audit
                )
            ),
            () => snapshot,
            crypto,
            new SignalPlaintextCodec(),
            writer,
            new SuppressedFactory<SignalTestContext>(
                options => new SignalTestContext(options),
                signals
            ),
            Options.Create(detection),
            DetectionTestTime.Clock(),
            NullLogger<DecoySweep<SignalTestContext>>.Instance
        );

        int recovered = await sweep.RunOnceAsync();

        Assert.Equal(rows, recovered);
        // Three chunks of at most 1,000 keys, one page each.
        Assert.Equal(3, audit.Statements.Count);
        Assert.All(audit.Statements, statement =>
        {
            Assert.InRange(statement.Parameters, 1, 1_000 + 10);
            Assert.True(statement.Parameters < StatementLimit);
        });
        Assert.InRange(
            audit.Statements.Max(statement => statement.Parameters),
            1_000,
            1_010
        );
        // 250 rows in groups of 55: four full groups and one of 30.
        Assert.Equal(5, signals.Statements.Count);
        Statement lookup = signals.Statements.MaxBy(statement =>
            statement.Parameters
        )!;
        output.WriteLine(
            $"SqlServer: sweep audit reads send at most {audit.Statements.Max(statement => statement.Parameters)} parameters, the signal lookup {lookup.Parameters}."
        );
        Assert.All(signals.Statements, statement =>
            Assert.Contains(
                "[security_signals]",
                statement.Text,
                StringComparison.Ordinal
            )
        );
        Assert.InRange(
            lookup.Parameters,
            55 * 2 * SubjectTags.PerBucket + 55 * 2,
            55 * 2 * SubjectTags.PerBucket + 55 * 2 + 10
        );
        Assert.True(lookup.Parameters + 500 <= StatementLimit);
    }

    private static ExclusionProbeContext Probe(
        SqlServerSuppressor suppressor
    ) =>
        new(
            new DbContextOptionsBuilder<ExclusionProbeContext>()
                .UseSqlServer(SqlServerSuppressor.Connection)
                .AddInterceptors(suppressor)
                .Options
        );

    // The product query of one key type, built but not run.
    private static IQueryable Query(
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
                return context
                    .Set<ProbeStringRow>()
                    .Where(row => !strings.Contains(row.Id));
            case ProbeKey.UniqueId:
                ImmutableArray<Guid> guids = exclusions.UserIdsAs(Guid.Parse);
                return context
                    .Set<ProbeGuidRow>()
                    .Where(row => !guids.Contains(row.Id));
            default:
                ImmutableArray<long> longs = exclusions.UserIdsAs(long.Parse);
                return context
                    .Set<ProbeLongRow>()
                    .Where(row => !longs.Contains(row.Id));
        }
    }

    private static void Run(IQueryable query)
    {
        foreach (object _ in (IEnumerable)query) { }
    }

    // The declared parameters of a ToQueryString text.
    private static int Declares(string sql) => DeclarePattern().Count(sql);

    private static DataTable Guids(int count)
    {
#pragma warning disable CA2000 // the reader owns the table until the statement ends
        var table = new DataTable();
#pragma warning restore CA2000
        table.Columns.Add("Id", typeof(Guid));
        for (int i = 0; i < count; i++)
        {
            table.Rows.Add(Guid.NewGuid());
        }
        return table;
    }

    [GeneratedRegex(@"CREATE (?:UNIQUE )?INDEX [^\r\n;]+")]
    private static partial Regex IndexPattern();

    [GeneratedRegex("^DECLARE @", RegexOptions.Multiline)]
    private static partial Regex DeclarePattern();
}

internal sealed record Statement(string Text, int Parameters)
{
    public override string ToString() =>
        string.Create(
            CultureInfo.InvariantCulture,
            $"[statement {Parameters}]"
        );
}

// Suppresses opening the connection and executing the command, records each
// statement with its parameter count, and answers reads from Responder
// (the command and the number of earlier reads of the same command text).
internal sealed class SqlServerSuppressor
    : DbCommandInterceptor,
        IDbConnectionInterceptor
{
    public const string Connection =
        "Server=sqlserver.invalid;Database=tasselli;Encrypt=True";

    private readonly ConcurrentQueue<Statement> _statements = new();
    private readonly ConcurrentDictionary<string, int> _calls = new();

    public Func<DbCommand, int, DataTable?>? Responder { get; set; }

    public IReadOnlyCollection<Statement> Statements => _statements;

    public ValueTask<InterceptionResult> ConnectionOpeningAsync(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(InterceptionResult.Suppress());

    public InterceptionResult ConnectionOpening(
        DbConnection connection,
        ConnectionEventData eventData,
        InterceptionResult result
    ) => InterceptionResult.Suppress();

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result
    ) => Read(command);

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(Read(command));

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result
    )
    {
        Record(command);
        return InterceptionResult<int>.SuppressWithResult(1);
    }

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(NonQueryExecuting(command, eventData, result));

    private InterceptionResult<DbDataReader> Read(DbCommand command)
    {
        Record(command);
        int call = _calls.AddOrUpdate(command.CommandText, 0, (_, n) => n + 1);
#pragma warning disable CA2000 // the reader owns the table until the statement ends
        DataTable table = Responder?.Invoke(command, call) ?? new DataTable();
#pragma warning restore CA2000
        return InterceptionResult<DbDataReader>.SuppressWithResult(
            table.CreateDataReader()
        );
    }

    private void Record(DbCommand command) =>
        _statements.Enqueue(
            new Statement(command.CommandText, command.Parameters.Count)
        );
}

internal sealed class SuppressedFactory<TContext>(
    Func<DbContextOptions<TContext>, TContext> create,
    SqlServerSuppressor suppressor
) : IDbContextFactory<TContext>
    where TContext : DbContext
{
    private readonly DbContextOptions<TContext> _options =
        new DbContextOptionsBuilder<TContext>()
            .UseSqlServer(SqlServerSuppressor.Connection)
            .AddInterceptors(suppressor)
            .Options;

    public TContext CreateDbContext() => create(_options);
}

// The four detection tables under one schema, for DDL generation.
internal sealed class DetectionDdlContext(
    DbContextOptions<DetectionDdlContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.AddTasselliDecoyRegistryTable("detect");
        modelBuilder.AddTasselliSecurityAlertTables("detect");
    }
}

// DDL generation without a server, shared by the provider DDL tests.
internal static class DdlProbe
{
    public static string Ddl<TContext>(
        Action<DbContextOptionsBuilder<TContext>> use
    )
        where TContext : DbContext
    {
        var builder = new DbContextOptionsBuilder<TContext>();
        use(builder);
        using var context = (TContext)
            Activator.CreateInstance(typeof(TContext), builder.Options)!;
        IModel model = context.GetService<IDesignTimeModel>().Model;
        return string.Join(
            "\n",
            context
                .GetService<IMigrationsSqlGenerator>()
                .Generate(
                    context
                        .GetService<IMigrationsModelDiffer>()
                        .GetDifferences(null, model.GetRelationalModel()),
                    model
                )
                .Select(command => command.CommandText)
        );
    }

    // The CREATE TABLE statement of one table.
    public static string Table(string sql, string name)
    {
        Match match = Regex.Match(
            sql,
            "CREATE TABLE " + Regex.Escape(name) + @" \(.*?\n\);",
            RegexOptions.Singleline
        );
        Assert.True(match.Success, name + " is not created.");
        return match.Value;
    }

    // The CREATE TABLE statement of one table, named as the provider writes
    // it (a regular expression).
    public static string TableMatching(string sql, string namePattern)
    {
        Match match = Regex.Match(
            sql,
            "CREATE TABLE " + namePattern + @" \(.*?\n\);",
            RegexOptions.Singleline
        );
        Assert.True(match.Success, namePattern + " is not created.");
        return match.Value;
    }
}

// The four detection tables without a schema (SQLite has none).
internal sealed class DetectionPlainDdlContext(
    DbContextOptions<DetectionPlainDdlContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.AddTasselliDecoyRegistryTable();
        modelBuilder.AddTasselliSecurityAlertTables();
    }
}
