using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The walk a checkpoint and a verification read: the items of the export
// read, with every hash recomputed from the stored columns, without Content.
public sealed class AuditHashWalkTests
{
    private const string Records = "Records:default";

    [Fact]
    public async Task TheRecordsWalkEqualsTheExportReadWithoutContent()
    {
        await using var f = new AuditFixture(checkpointEvery: 5000);
        await f.InitializeAsync();
        // Three pages, the last one short.
        await AddAsync(f, Enumerable.Range(0, 1_020).Select(i => "b" + i));
        Assert.Equal(1_020, await f.SealAsync());
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Guid[] ids =
            [
                .. (await db.Set<AuditSealRecord>().ToListAsync())
                    .Where(seal => seal.Sequence is 3 or 500 or 501)
                    .OrderBy(seal => seal.Sequence)
                    .Select(seal => seal.EntryId),
            ];
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == ids[0] || row.Id == ids[2])
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.DisplayName, "Mallory")
                );
            // Only a hand that ignores the foreign key removes an entry.
            await db.Database.OpenConnectionAsync();
            await db.Database.ExecuteSqlRawAsync("PRAGMA foreign_keys = OFF");
            await db.Set<AuditEntryRecord>()
                .Where(row => row.Id == ids[1])
                .ExecuteDeleteAsync();
        }

        List<AuditChainItem> walk = await AssertSameAsync(f.Source, Records);

        Assert.Equal(1_020, walk.Count);
        Assert.Null(walk[499].RecomputedContentHash);
        Assert.NotEqual(
            walk[500].Seal.ContentHash,
            walk[500].RecomputedContentHash
        );
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.Equal(1_020, report.EntriesChecked);
        Assert.Equal(
            [3L, 501L],
            report
                .Issues.Where(issue =>
                    issue.Kind == AuditVerificationIssueKind.ContentAltered
                )
                .Select(issue => issue.Sequence)
        );
    }

    [Fact]
    public async Task TheAccessWalkEqualsTheExportReadWithoutContent()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.FailAsync();
        await f.SealAsync();

        Assert.NotEmpty(await AssertSameAsync(f.Source, "Access:default"));
    }

    // The JSON of one entry alone is above the ceiling.
    [Fact]
    public async Task TheWalkBuildsNoContent()
    {
        await using var f = new AuditFixture(checkpointEvery: 100);
        await f.InitializeAsync();
        await AddAsync(f, Enumerable.Repeat(new string('x', 20_000), 100));
        await f.SealAsync();
        _ = await MeasureAsync(f);
        Assert.InRange(await MeasureAsync(f) / 100, 0, 110_000);

        static async Task<long> MeasureAsync(AuditFixture f)
        {
            // SQLite completes every call on this thread.
            long before = GC.GetAllocatedBytesForCurrentThread();
            AuditVerificationReport report = await f.VerifyAsync();
            long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
            Assert.True(report.IsValid, string.Join(",", report.Issues));
            return allocated;
        }
    }

    // A retrying strategy buffers the rows; the walk, the seal and the
    // checkpoint read the same.
    [Fact]
    public async Task TheWalkAndTheSealWorkUnderARetryingStrategy()
    {
        await using var f = new AuditFixture(checkpointEvery: 3);
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d");
        var source = new EfRecordsChainSource<DbContext>(_ =>
        {
            DbContextOptionsBuilder<AuditTestContext> options = new();
            options.UseSqlite(
                "Data Source=" + f.Path + ";Pooling=False",
                sqlite =>
                    sqlite.ExecutionStrategy(
                        dependencies => new RetryingStrategy(dependencies)
                    )
            );
            return ValueTask.FromResult<DbContext>(
                new AuditTestContext(options.Options)
            );
        });
        Assert.Equal(
            4,
            await f.Sealer().SealAsync(source, Records, "sealer-a", default)
        );
        Assert.Equal(4, (await AssertSameAsync(source, Records)).Count);
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.Equal(1, report.CheckpointsVerified);
        AuditFixture.Consistent(report);
    }

    // One save: a commit per entry would take most of the test.
    private static async Task AddAsync(
        AuditFixture f,
        IEnumerable<string> names
    )
    {
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.AddRange(names.Select(name => new AuditBatch { Name = name }));
            await db.SaveChangesAsync();
        }
    }

    private static async Task<List<AuditChainItem>> AssertSameAsync(
        IAuditChainSource source,
        string chainId
    )
    {
        Assert.IsAssignableFrom<IAuditHashSource>(source);
        List<AuditChainItem> walk = await source
            .ReadHashesAsync(chainId, 1, long.MaxValue, default)
            .ToListAsync();
        List<AuditChainItem> full = await source
            .ReadSealedAsync(chainId, 1, long.MaxValue, default)
            .ToListAsync();
        Assert.Equal(full.Select(item => item with { Content = null }), walk);
        Assert.All(full, item =>
            Assert.Equal(
                item.RecomputedContentHash is null,
                item.Content is null
            )
        );
        return walk;
    }
}
