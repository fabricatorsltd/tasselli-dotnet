using System.Data.Common;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The gauge of the oldest entry waiting for its seal.
public sealed partial class AuditChainTests
{
    [Fact]
    public async Task TheOldestPendingAgeGrowsWhileNothingIsSealed()
    {
        await using AuditFixture f = await WaitingAsync(1);
        using AuditSealer sealer = Hosted(f, 1, f.Source);
        Assert.Empty(Ages(sealer.Ages));
        await sealer.SealPendingAsync();
        // More entries for a chain whose head is gone, so it always fails.
        await WaitAsync(f, "t0");
        await using (AuditTestContext db = f.CreateDbContext())
        {
            await db.Set<AuditChainHeadRecord>().ExecuteDeleteAsync();
        }
        f.Clock.Advance(TimeSpan.FromSeconds(1));

        await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
            sealer.SealPendingAsync()
        );
        Assert.Equal([("Records", null, 1)], Ages(sealer.Ages));
        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal([("Records", null, 7201)], Ages(sealer.Ages));
    }

    [Fact]
    public async Task TheOldestPendingAgeFollowsWhatAPassLeft()
    {
        await using AuditFixture f = await WaitingAsync(3);
        using AuditSealer sealer = Hosted(f, 1, f.Source);
        f.Clock.Advance(TimeSpan.FromSeconds(10));

        // One place: t0 is sealed, and of the others only that they are not
        // older than it is known until the next pass.
        await sealer.SealPendingAsync();
        Assert.Equal([("Records", null, 12)], Ages(sealer.Ages));
        await sealer.SealPendingAsync();
        Assert.Equal([("Records", null, 11)], Ages(sealer.Ages));
        await sealer.SealPendingAsync();
        await sealer.SealPendingAsync();
        Assert.Equal([("Records", null, 0)], Ages(sealer.Ages));

        // Nothing waited at the last pass; long after it, that says nothing.
        f.Clock.Advance(TimeSpan.FromMinutes(5));
        Assert.Equal([("Records", null, 0)], Ages(sealer.Ages));
        f.Clock.Advance(TimeSpan.FromTicks(1));
        Assert.Empty(Ages(sealer.Ages));
    }

    [Fact]
    public async Task TheOldestPendingAgeOfATenantDatabaseLeavesOutForeignChains()
    {
        await using TenantDatabases tenants = await TenantDatabases.CreateAsync(
            postgres: false,
            2
        );
        await tenants.WriteAsync(1, "s2.c-acme");
        tenants.Advance(TimeSpan.FromHours(1));
        await tenants.WriteAsync(2, "s2.c-acme");
        using AuditTenantSealer sealer = tenants.Sealer();
        foreach (TenantDatabase database in tenants.Databases.Take(2))
        {
            await sealer.SealDatabaseAsync(database);
        }
        Assert.Equal(
            [("Records", (short)1, 0), ("Records", (short)2, 0)],
            Ages(sealer.Ages)
        );
    }

    // The entries and the seals grow for ever; the pending rows do not.
    [Fact]
    public async Task ThePendingListSearchesTheEntriesAndTheSeals()
    {
        await using AuditFixture f = await WaitingAsync(2);
        var plan = new PlanReader();
        DbContextOptions<AuditTestContext> options =
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .AddInterceptors(plan)
                .Options;
        var source = new EfRecordsChainSource<AuditTestContext>(_ =>
            ValueTask.FromResult<DbContext>(new AuditTestContext(options))
        );

        Assert.Equal(
            2,
            (await source.ListPendingChainsAsync(10, default)).Count
        );

        Assert.Contains(plan.Steps, step =>
            step.StartsWith("SEARCH", StringComparison.Ordinal)
        );
        Assert.DoesNotContain(plan.Steps, step =>
            step.StartsWith("SCAN", StringComparison.Ordinal)
            && !step.StartsWith("SCAN a ", StringComparison.Ordinal)
            && step != "SCAN a"
        );
    }

    private static (string? Stream, short? Database, double Seconds)[] Ages(
        OldestPendingAge ages
    )
    {
        var values = new List<(string?, short?, double)>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                ReferenceEquals(instrument.Meter, ages.Meter)
                && instrument.Name == "tasselli.audit.oldest_pending_age"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, tags, _) =>
            {
                string? stream = null;
                short? database = null;
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == "tasselli.audit.stream")
                    {
                        stream = (string?)tag.Value;
                    }
                    else if (tag.Key == "tasselli.database")
                    {
                        database = (short?)tag.Value;
                    }
                }
                values.Add((stream, database, value));
            }
        );
        listener.Start();
        listener.RecordObservableInstruments();
        return [.. values.OrderBy(value => value.Item2)];
    }

    // Asks SQLite for the plan of every query before it runs.
    private sealed class PlanReader : DbCommandInterceptor
    {
        public List<string> Steps { get; } = [];

        public override async ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            string text = command.CommandText;
#pragma warning disable CA2100 // The text EF Core is about to send.
            command.CommandText = "EXPLAIN QUERY PLAN " + text;
            await using (
                DbDataReader reader = await command.ExecuteReaderAsync(
                    cancellationToken
                )
            )
            {
                while (await reader.ReadAsync(cancellationToken))
                {
                    Steps.Add(reader.GetString(3));
                }
            }
            command.CommandText = text;
#pragma warning restore CA2100
            return result;
        }
    }
}
