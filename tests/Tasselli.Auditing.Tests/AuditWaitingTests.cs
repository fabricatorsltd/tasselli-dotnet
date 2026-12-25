using System.Data.Common;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The entries that wait for their seal, in the report of a verification.
public sealed partial class AuditChainTests
{
    private const string AccessChain = "Access:default";

    [Fact]
    public Task AVerificationReportsTheEntriesThatWait() =>
        EntriesThatWaitAreReported(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAVerificationReportsTheEntriesThatWait() =>
        EntriesThatWaitAreReported(true);

    [Fact]
    public Task AVerificationReportsTheAccessEntriesThatWait() =>
        AccessEntriesThatWaitAreReported(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAVerificationReportsTheAccessEntriesThatWait() =>
        AccessEntriesThatWaitAreReported(true);

    [Fact]
    public Task OnlyWhatTheSealerWillSealWaits() =>
        OnlyWhatIsSealedWaits(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyWhatTheSealerWillSealWaits() =>
        OnlyWhatIsSealedWaits(true);

    [Fact]
    public Task OnlyTheAccessEntriesTheSealerWillSealWait() =>
        OnlyTheAccessEntriesToSealWait(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyTheAccessEntriesTheSealerWillSealWait() =>
        OnlyTheAccessEntriesToSealWait(true);

    [Fact]
    public async Task AnUnsignedTailAndEntriesThatWaitAreOneIssue()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d");
        Assert.Equal(4, await f.SealAsync());
        await f.AddBatchesAsync("e");

        AuditVerificationReport report = await f.VerifyAsync();

        Assert.Equal(1, report.UnsignedTail);
        Assert.Equal(1, report.Waiting);
        Assert.Equal(Unproven(4), report.Issues);
    }

    // The issue stands beside what is wrong with the chain, and is not one of
    // the failures that the metric counts.
    [Fact]
    public async Task EntriesThatWaitAreNoVerificationFailure()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d");
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name == "tasselli.audit.verification_failures"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) =>
            {
                if (CountsFailures.Value)
                {
                    Interlocked.Add(ref failures, value);
                }
            }
        );
        listener.Start();
        CountsFailures.Value = true;

        Assert.Equal(Unproven(3), (await f.VerifyAsync()).Issues);
        Assert.Equal(0, Interlocked.Read(ref failures));

        Guid altered = await IdAtAsync(f, 2);
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == altered)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ReasonText, "edited")
                );
        }
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.Contains(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
        );
        Assert.Single(report.Issues, Unproven(3)[0]);
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task AChainWithNothingSealedReportsWhatWaits()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("a");

        AuditVerificationReport report = await f.VerifyAsync();
        AuditVerificationReport empty = await f.VerifyAsync("Records:other");

        Assert.Equal(0, report.EntriesChecked);
        Assert.Equal(1, report.Waiting);
        Assert.Equal(AuditFixture.Start, report.WaitingSince);
        Assert.Equal(Unproven(0), report.Issues);
        Assert.Equal(0, empty.Waiting);
        Assert.Null(empty.WaitingSince);
        Assert.Equal(Unproven(0), empty.Issues);
    }

    [Fact]
    public async Task AnEntrySealedDuringAVerificationIsStillReported()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d");
        var sealing = new BeforeTheHead(async () =>
        {
            Assert.Equal(1, await f.SealAsync());
            Assert.NotNull(await f.SignHeadAsync());
        });
        DbContextOptions<AuditTestContext> options =
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .AddInterceptors(sealing)
                .Options;

        AuditVerificationReport report =
            await new AuditChainVerifier([]).VerifySourceAsync(
                new EfRecordsChainSource<AuditTestContext>(_ =>
                    ValueTask.FromResult<DbContext>(
                        new AuditTestContext(options)
                    )
                ),
                Chain,
                f.Signer.PublicKeys
            );

        // Counted while it waited, and checked with its seal.
        Assert.Equal(1, report.Waiting);
        Assert.Equal(4, report.EntriesChecked);
        Assert.Equal(Unproven(4), report.Issues);
        Assert.Empty((await f.VerifyAsync()).Issues);
    }

    // A source written by a host has nothing that counts them.
    [Fact]
    public async Task ASourceOfAHostAndAnExportDoNotSayWhatWaits()
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d");
        Assert.Equal(1, (await f.VerifyAsync()).Waiting);
        var verifier = new AuditChainVerifier([]);
        using var bundle = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            bundle,
            new AuditExportRequest(Chain, AuditExportFormat.JsonLines),
            default
        );
        bundle.Position = 0;

        foreach (
            AuditVerificationReport report in new[]
            {
                await verifier.VerifySourceAsync(
                    new RacingSource(f.Source),
                    Chain,
                    f.Signer.PublicKeys
                ),
                await verifier.VerifyBundleAsync(bundle, f.Signer.PublicKeys),
            }
        )
        {
            Assert.Equal(3, report.EntriesChecked);
            Assert.Null(report.Waiting);
            Assert.Null(report.WaitingSince);
            Assert.Empty(report.Issues);
        }
    }

    [Theory]
    [InlineData(long.MinValue, false)]
    [InlineData(long.MaxValue, true)]
    public async Task APendingRowWithAnImpossibleDateStillCounts(
        long ticks,
        bool latest
    )
    {
        await using AuditFixture f = await SealedAsync(false, 3);
        await f.AddBatchesAsync("d");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.RecordedUtcTicks, ticks)
                );
        }

        AuditVerificationReport report = await f.VerifyAsync();

        Assert.Equal(1, report.Waiting);
        Assert.Equal(
            latest ? DateTimeOffset.MaxValue : DateTimeOffset.MinValue,
            report.WaitingSince
        );
    }

    // The entries and the seals grow for ever, and so may another chain.
    [Fact]
    public async Task TheCountOfWhatWaitsSearchesEveryTable()
    {
        await using AuditFixture f = await WaitingAsync(2);
        var plan = new PlanReader();
        DbContextOptions<AuditTestContext> options =
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .AddInterceptors(plan)
                .Options;
        IAuditChainSource source = new EfRecordsChainSource<AuditTestContext>(
            _ => ValueTask.FromResult<DbContext>(new AuditTestContext(options))
        );

        AuditPendingCount? count = await source.CountPendingAsync(
            "Records:t1",
            default
        );

        Assert.Equal(1, count?.Entries);
        Assert.Equal(
            3,
            plan.Steps.Count(step =>
                step.StartsWith("SEARCH", StringComparison.Ordinal)
            )
        );
        Assert.DoesNotContain(plan.Steps, step =>
            step.StartsWith("SCAN", StringComparison.Ordinal)
        );
    }

    private static async Task EntriesThatWaitAreReported(bool postgres)
    {
        await using AuditFixture f = await SealedAsync(postgres, 3);
        AuditVerificationReport quiet = await f.VerifyAsync();
        Assert.Equal(0, quiet.Waiting);
        Assert.Null(quiet.WaitingSince);

        DateTimeOffset since = f.Clock.GetUtcNow();
        await f.AddBatchesAsync("d", "e");

        await ReportsTwoThatWaitAsync(
            f.Source,
            Chain,
            f.Signer.PublicKeys,
            3,
            since
        );
        Assert.Equal(2, await f.SealAsync());
        await f.SignHeadAsync();
        AuditVerificationReport after = await f.VerifyAsync();
        Assert.Equal(0, after.Waiting);
        Assert.Empty(after.Issues);
    }

    private static async Task AccessEntriesThatWaitAreReported(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        await f.LoginAsync();
        long last = await f.SealAsync();
        await f.SignHeadAsync();
        AuditVerificationReport quiet = await f.VerifyAsync();
        Assert.Equal(0, quiet.Waiting);
        Assert.Empty(quiet.Issues);

        DateTimeOffset since = f.Clock.GetUtcNow() + TimeSpan.FromSeconds(1);
        for (int index = 0; index < 2; index++)
        {
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            await f.FailAsync();
        }

        await ReportsTwoThatWaitAsync(
            f.Source,
            AccessChain,
            f.Signer.PublicKeys,
            last,
            since
        );
        Assert.Equal(2, await f.SealAsync());
        await f.SignHeadAsync();
        AuditVerificationReport after = await f.VerifyAsync();
        Assert.Equal(0, after.Waiting);
        Assert.Empty(after.Issues);
    }

    private static async Task ReportsTwoThatWaitAsync(
        IAuditChainSource source,
        string chainId,
        IReadOnlyList<AuditPublicKey> keys,
        long last,
        DateTimeOffset since
    )
    {
        var verifier = new AuditChainVerifier([]);
        AuditVerificationReport open = await verifier.VerifySourceAsync(
            source,
            chainId,
            keys
        );
        Assert.Equal(2, open.Waiting);
        Assert.Equal(since, open.WaitingSince);
        Assert.Equal(0, open.UnsignedTail);
        Assert.Equal(last, open.EntriesChecked);
        Assert.Equal(Unproven(last), open.Issues);

        // A range that names its end says nothing about what comes after it.
        AuditVerificationReport closed = await verifier.VerifySourceAsync(
            source,
            chainId,
            keys,
            new AuditVerificationOptions { ToSequence = last }
        );
        Assert.Equal(2, closed.Waiting);
        Assert.Equal(since, closed.WaitingSince);
        Assert.Empty(closed.Issues);
    }

    private static async Task OnlyWhatIsSealedWaits(bool postgres)
    {
        await using AuditFixture f = await SealedAsync(postgres, 3);
        await f.AddBatchesAsync("orphan", "moved", "d", "e");
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Guid orphan = entries[3].Id;
        Guid moved = entries[4].Id;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditPendingRecord>()
                .Where(row => row.EntryId == orphan)
                .ExecuteDeleteAsync();
            await db.Set<AuditPendingRecord>()
                .Where(row => row.EntryId == moved)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainId, "Records:other")
                );
            // A sealed entry and one that does not exist, both older.
            db.AddRange(
                new[] { entries[0].Id, Guid.NewGuid() }.Select(
                    id => new AuditPendingRecord
                    {
                        EntryId = id,
                        ChainId = Chain,
                        RecordedUtcTicks = 1,
                    }
                )
            );
            await db.SaveChangesAsync();
        }

        AuditVerificationReport report = await f.VerifyAsync();
        AuditVerificationReport other = await f.VerifyAsync("Records:other");

        Assert.Equal(2, report.Waiting);
        Assert.Equal(
            entries[5].RecordedUtcTicks,
            report.WaitingSince?.UtcTicks
        );
        Assert.Equal(0, other.Waiting);
        Assert.Equal(
            [entries[5].Id, entries[6].Id],
            (await f.Source.ReadPendingAsync(Chain, 100, default)).Select(
                candidate => candidate.EntryId
            )
        );
    }

    private static async Task OnlyTheAccessEntriesToSealWait(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        await f.LoginAsync();
        Assert.True(await f.SealAsync() > 0);
        for (int index = 0; index < 4; index++)
        {
            f.Clock.Advance(TimeSpan.FromSeconds(1));
            await f.FailAsync();
        }
        List<AuthenticationAuditRecord> audits = await f.AuditsAsync();
        AuthenticationAuditRecord[] failures = [.. audits.TakeLast(4)];
        Guid orphan = failures[0].Id;
        Guid moved = failures[1].Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AccessPendingRecord>()
                .Where(row => row.AuditId == orphan)
                .ExecuteDeleteAsync();
            await db.Set<AccessPendingRecord>()
                .Where(row => row.AuditId == moved)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainId, "Access:other")
                );
            db.AddRange(
                new[] { audits[0].Id, Guid.NewGuid() }.Select(
                    id => new AccessPendingRecord
                    {
                        AuditId = id,
                        ChainId = AccessChain,
                        OccurredUtcTicks = 1,
                    }
                )
            );
            await db.SaveChangesAsync();
        }

        AuditVerificationReport report = await f.VerifyAsync();
        AuditVerificationReport other = await f.VerifyAsync("Access:other");

        Assert.Equal(2, report.Waiting);
        Assert.Equal(
            failures[2].OccurredUtcTicks,
            report.WaitingSince?.UtcTicks
        );
        Assert.Equal(0, other.Waiting);
        Assert.Equal(
            [failures[2].Id, failures[3].Id],
            (await f.Source.ReadPendingAsync(AccessChain, 100, default)).Select(
                candidate => candidate.EntryId
            )
        );
    }

    // Runs once, before the first command that reads the head of a chain.
    private sealed class BeforeTheHead(Func<Task> run) : DbCommandInterceptor
    {
        private int _reads;

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command.CommandText.Contains(
                    "audit_chain_heads",
                    StringComparison.Ordinal
                )
                && Interlocked.Increment(ref _reads) == 1
            )
            {
                await run();
            }
            return result;
        }
    }
}
