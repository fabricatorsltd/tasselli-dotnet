using System.Collections;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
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

    // A retrying strategy buffers the rows, so a read that fails in the middle
    // of a page starts that page again: the batch to seal, then each page of
    // the walk.
    [Fact]
    public async Task TheWalkAndTheSealWorkUnderARetryingStrategy()
    {
        await using var f = new AuditFixture(checkpointEvery: 5000);
        await f.InitializeAsync();
        await AddAsync(f, Enumerable.Range(0, 510).Select(i => "b" + i));
        var failing = new FailingRead();
        var source = new EfRecordsChainSource<DbContext>(_ =>
        {
            DbContextOptionsBuilder<AuditTestContext> options = new();
            options
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False", sqlite =>
                    sqlite.ExecutionStrategy(
                        dependencies => new RetryingStrategy(dependencies)
                    )
                )
                .AddInterceptors(failing);
            return ValueTask.FromResult<DbContext>(
                new AuditTestContext(options.Options)
            );
        });

        failing.Arm(250);
        Assert.Equal(
            510,
            await f.Sealer().SealAsync(source, Records, "sealer-a", default)
        );
        Assert.False(failing.Armed);

        foreach (int row in new[] { 250, 505 })
        {
            failing.Arm(row);
            List<AuditChainItem> walk = await source
                .ReadHashesAsync(Records, 1, long.MaxValue, default)
                .ToListAsync();
            Assert.False(failing.Armed);
            Assert.Equal(
                Enumerable.Range(1, 510).Select(i => (long)i),
                walk.Select(item => item.Seal.Sequence)
            );
            Assert.Equal(
                510,
                walk.Select(item => item.Seal.EntryId).Distinct().Count()
            );
            Assert.All(walk, item =>
                Assert.Equal(item.Seal.ContentHash, item.RecomputedContentHash)
            );
        }
        await AssertSameAsync(source, Records);
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.Equal(510, report.EntriesChecked);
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

    // Once armed, the read of that row, counted over every result, fails as a
    // dropped connection does.
    private sealed class FailingRead : DbCommandInterceptor
    {
        private int _left;

        public bool Armed => _left > 0;

        public void Arm(int row) => _left = row;

        public override async ValueTask<DbDataReader> ReaderExecutedAsync(
            DbCommand command,
            CommandExecutedEventData eventData,
            DbDataReader result,
            CancellationToken cancellationToken = default
        )
        {
            await ValueTask.CompletedTask;
            return new Reader(this, result);
        }

        private void Next()
        {
            if (_left > 0 && --_left == 0)
            {
                throw new TransientDbException();
            }
        }

        private sealed class Reader(FailingRead owner, DbDataReader inner)
            : DbDataReader
        {
            public override int Depth => inner.Depth;

            public override int FieldCount => inner.FieldCount;

            public override bool HasRows => inner.HasRows;

            public override bool IsClosed => inner.IsClosed;

            public override int RecordsAffected => inner.RecordsAffected;

            public override object this[int ordinal] => inner[ordinal];

            public override object this[string name] => inner[name];

            public override bool Read()
            {
                bool row = inner.Read();
                if (row)
                {
                    owner.Next();
                }
                return row;
            }

            public override bool NextResult() => inner.NextResult();

            public override void Close() => inner.Close();

            public override T GetFieldValue<T>(int ordinal) =>
                inner.GetFieldValue<T>(ordinal);

            public override bool GetBoolean(int ordinal) =>
                inner.GetBoolean(ordinal);

            public override byte GetByte(int ordinal) => inner.GetByte(ordinal);

            public override long GetBytes(
                int ordinal,
                long dataOffset,
                byte[]? buffer,
                int bufferOffset,
                int length
            ) =>
                inner.GetBytes(
                    ordinal,
                    dataOffset,
                    buffer,
                    bufferOffset,
                    length
                );

            public override char GetChar(int ordinal) => inner.GetChar(ordinal);

            public override long GetChars(
                int ordinal,
                long dataOffset,
                char[]? buffer,
                int bufferOffset,
                int length
            ) =>
                inner.GetChars(
                    ordinal,
                    dataOffset,
                    buffer,
                    bufferOffset,
                    length
                );

            public override string GetDataTypeName(int ordinal) =>
                inner.GetDataTypeName(ordinal);

            public override DateTime GetDateTime(int ordinal) =>
                inner.GetDateTime(ordinal);

            public override decimal GetDecimal(int ordinal) =>
                inner.GetDecimal(ordinal);

            public override double GetDouble(int ordinal) =>
                inner.GetDouble(ordinal);

            public override IEnumerator GetEnumerator() =>
                inner.GetEnumerator();

            public override Type GetFieldType(int ordinal) =>
                inner.GetFieldType(ordinal);

            public override float GetFloat(int ordinal) =>
                inner.GetFloat(ordinal);

            public override Guid GetGuid(int ordinal) => inner.GetGuid(ordinal);

            public override short GetInt16(int ordinal) =>
                inner.GetInt16(ordinal);

            public override int GetInt32(int ordinal) =>
                inner.GetInt32(ordinal);

            public override long GetInt64(int ordinal) =>
                inner.GetInt64(ordinal);

            public override string GetName(int ordinal) =>
                inner.GetName(ordinal);

            public override int GetOrdinal(string name) =>
                inner.GetOrdinal(name);

            public override string GetString(int ordinal) =>
                inner.GetString(ordinal);

            public override object GetValue(int ordinal) =>
                inner.GetValue(ordinal);

            public override int GetValues(object[] values) =>
                inner.GetValues(values);

            public override bool IsDBNull(int ordinal) =>
                inner.IsDBNull(ordinal);

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    inner.Dispose();
                }
                base.Dispose(disposing);
            }
        }
    }
}
