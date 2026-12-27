using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// What a save records when another interceptor saves again inside it, and
// when the key of an owner is not a value with a text of its own.
public sealed class AuditCaptureSaveTests
{
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public Task ASaveInsideASaveKeepsEveryEntry(bool first, bool sync) =>
        SaveInsideASave(false, first, sync);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresASaveInsideASaveKeepsEveryEntry()
    {
        await SaveInsideASave(true, true, false);
        await SaveInsideASave(true, false, false);
    }

    // The records of the first save are no longer tracked by the second.
    [Fact]
    public async Task ASaveInsideASaveThatClearsTheTrackerKeepsTheEntry()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var again = new SaveAgain(db =>
        {
            db.ChangeTracker.Clear();
            db.Add(new AuditBatch { Name = "B-1" });
        });
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, again, true);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        Assert.Equal(
            ["batch", "counter"],
            (await f.EntriesAsync())
                .Select(entry => entry.EntityType)
                .Order(StringComparer.Ordinal)
        );
    }

    // EF Core does not call the interceptors for a save that one of them
    // refuses before it begins.
    [Fact]
    public async Task ARefusedInsertLeavesNoEntryToALaterSave()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, new RefuseX(), false);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            var refused = new AuditCounter { Name = "X" };
            db.Add(refused);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
            db.Entry(refused).State = EntityState.Detached;
            db.Add(new AuditCounter { Name = "C-1" });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Contains("C-1", entry.Payload, StringComparison.Ordinal);
    }

    // The interceptor gives up on its own save, and the caller's goes on.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AFailedSaveInsideASaveLeavesTheEntryOfTheFirst(
        bool retries
    )
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var note = new AuditNote();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            db.Add(note);
            await db.SaveChangesAsync();
        }
        var again = new SaveAgain(db => db.Add(new AuditNote { Id = note.Id }))
        {
            Forgives = true,
            Retries = retries,
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, again, true);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        Assert.True(again.Failed);
        Assert.Equal(retries, again.Retried);
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal(AuditAction.Created, entry.Action);
    }

    [Fact]
    public async Task AChangeOfAnOwnedValueGoesToTheOwnerWithTheSameKey()
    {
        await using var f = new AuditFixture();
        await using (AuditBlobContext db = Blobs(f))
        {
            await db.Database.EnsureCreatedAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditBlobContext db = Blobs(f))
            {
                db.AddRange(new AuditBlob([1]), new AuditBlob([2]));
                await db.SaveChangesAsync();
            }
            await using (AuditBlobContext db = Blobs(f))
            {
                List<AuditBlob> blobs = await db.Set<AuditBlob>()
                    .OrderBy(blob => blob.Id)
                    .ToListAsync();
                blobs[1].Address.City = "Bari";
                await db.SaveChangesAsync();
            }
        }
        await using AuditBlobContext check = Blobs(f);
        AuditEntryRecord entry = await check
            .Set<AuditEntryRecord>()
            .SingleAsync(row => row.Action == AuditAction.Modified);
        Assert.Equal(
            "[\"" + Convert.ToBase64String([2]) + "\"]",
            entry.EntityKey
        );
    }

    // The owned rows that go away still name their owner.
    [Fact]
    public async Task AnOwnedValueReplacedOrRemovedIsAChangeOfItsOwner()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(
                    new AuditBatch
                    {
                        Address = new() { City = "Bari" },
                        Lines =
                        {
                            new() { Sku = "a" },
                            new() { Sku = "b" },
                        },
                    }
                );
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
                batch.Address = new() { City = "Lecce" };
                await db.SaveChangesAsync();
                batch.Address = null;
                await db.SaveChangesAsync();
                batch.Lines.RemoveAt(0);
                await db.SaveChangesAsync();
                batch.Lines.Clear();
                await db.SaveChangesAsync();
            }
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(5, entries.Count);
        Assert.Single(entries.Select(entry => entry.EntityKey).Distinct());
    }

    [Fact]
    public async Task AChangeOfAnOwnedValueWithoutItsOwnerIsRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var batch = new AuditBatch { Address = new() { City = "Bari" } };
            db.Entry(batch).Reference(row => row.Address).TargetEntry!.State =
                EntityState.Modified;
            Assert.Empty(db.ChangeTracker.Entries<AuditBatch>());
            Assert.Equal(
                AuditErrorCodes.DisconnectedUpdate,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
    }

    private static async Task SaveInsideASave(
        bool server,
        bool first,
        bool sync
    )
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        var again = new SaveAgain(db =>
        {
            db.Set<AuditCounter>().Local.Single().Name = "C-2";
            db.Add(new AuditBatch { Name = "B-1" });
        });
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, again, first);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            if (sync)
            {
#pragma warning disable CA1849 // The synchronous save is what is tested.
                db.SaveChanges();
#pragma warning restore CA1849
            }
            else
            {
                await db.SaveChangesAsync();
            }
            await transaction.CommitAsync();
        }
        Assert.True(again.Done);
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(3, entries.Count);
        AuditEntryRecord created = entries.Single(entry =>
            entry.EntityType == "counter" && entry.Action == AuditAction.Created
        );
        Assert.Equal("[1]", created.EntityKey);
        Assert.Equal(
            "C-1",
            AuditCaptureTests
                .Fields(created)["Name"]
                .GetProperty("new")
                .GetString()
        );
        AuditEntryRecord modified = entries.Single(entry =>
            entry.Action == AuditAction.Modified
        );
        Assert.Equal(
            "C-1",
            AuditCaptureTests
                .Fields(modified)["Name"]
                .GetProperty("old")
                .GetString()
        );
        Assert.Contains(entries, entry => entry.EntityType == "batch");
        await using AuditTestContext check = f.CreateDbContext();
        Assert.Equal(3, await check.Set<AuditPendingRecord>().CountAsync());
    }

    private static AuditTestContext With(
        AuditFixture f,
        IInterceptor interceptor,
        bool first
    )
    {
        var options = new DbContextOptionsBuilder<AuditTestContext>();
        if (f.Postgres)
        {
            using AuditTestContext database = f.CreateDbContext();
            TestServer.UseConnection(
                options,
                database.Database.GetConnectionString()!
            );
        }
        else
        {
            options.UseSqlite("Data Source=" + f.Path + ";Pooling=False");
        }
        if (first)
        {
            options.AddInterceptors(interceptor);
        }
        options.UseTasselliAuditTrail(f.Services);
        if (!first)
        {
            options.AddInterceptors(interceptor);
        }
        return new(options.Options);
    }

    private static AuditBlobContext Blobs(AuditFixture f) =>
        new(
            new DbContextOptionsBuilder<AuditBlobContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .UseTasselliAuditTrail(f.Services)
                .Options
        );

    private sealed class RefuseX : SaveChangesInterceptor
    {
        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            eventData
                .Context!.Set<AuditCounter>()
                .Local.Any(counter => counter.Name == "X")
                ? throw new InvalidOperationException("Refused.")
                : ValueTask.FromResult(result);
    }

    // Changes something and saves again, once, after the first save.
    private sealed class SaveAgain(Action<DbContext> change)
        : SaveChangesInterceptor
    {
        public bool Forgives { get; init; }

        public bool Retries { get; init; }

        public bool Retried { get; private set; }

        public bool Done { get; private set; }

        public bool Failed { get; private set; }

        public override int SavedChanges(
            SaveChangesCompletedEventData eventData,
            int result
        )
        {
            if (!Done)
            {
                Done = true;
                change(eventData.Context!);
                eventData.Context!.SaveChanges();
            }
            return result;
        }

        public override async ValueTask<int> SavedChangesAsync(
            SaveChangesCompletedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            if (Done)
            {
                return result;
            }
            Done = true;
            change(eventData.Context!);
            try
            {
                await eventData.Context!.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException error) when (Forgives)
            {
                Failed = true;
                foreach (EntityEntry entry in error.Entries)
                {
                    entry.State = EntityState.Detached;
                }
                if (Retries)
                {
                    eventData.Context!.Add(new AuditNote());
                    await eventData.Context!.SaveChangesAsync(
                        cancellationToken
                    );
                    Retried = true;
                }
            }
            return result;
        }
    }
}

[AuditedRecord]
internal sealed class AuditBlob(byte[] id)
{
    public byte[] Id { get; set; } = id;
    public AuditAddress Address { get; set; } = new();
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditBlobContext(
    DbContextOptions<AuditBlobContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<AuditBlob>(blob =>
        {
            blob.Property(row => row.Version).IsConcurrencyToken();
            blob.OwnsOne(row => row.Address);
            blob.IsAuditedRecord(options => options.EntityType("blob"));
        });
    }
}
