using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// What a save records when another interceptor saves again inside it, and
// when the key of an owner is not a value with a text of its own.
public sealed class AuditCaptureSaveTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task ASaveInsideASaveKeepsEveryEntry(bool sync) =>
        SaveInsideASave(false, sync);

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 1)]
    [InlineData(false, 2)]
    public Task ASaveBeforeTheEntriesAreWrittenIsRefused(
        bool sync,
        int attempts
    ) => SaveTooEarly(false, sync, attempts);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresASaveInsideASaveKeepsEveryEntry()
    {
        await SaveInsideASave(true, false);
        await SaveTooEarly(true, false, 2);
        await RolledBack(true, false, false);
        await RolledBack(true, true, false);
    }

    // The first save fails with the second, and its rows are rolled back.
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public Task ARolledBackInsertLeavesNoEntryToALaterSave(
        bool concurrency,
        bool pooled
    ) => RolledBack(false, concurrency, pooled);

    // The row can still be in the transaction, and the tracker does not show
    // whether a savepoint took it away. EF Core reports a conflict to no
    // interceptor, and the other failures to all.
    [Theory]
    [InlineData("refusal", false)]
    [InlineData("refusal", true)]
    [InlineData("conflict", false)]
    [InlineData("conflict", true)]
    [InlineData("entries", false)]
    [InlineData("entries", true)]
    [InlineData("unaccepted", false)]
    [InlineData("unaccepted", true)]
    public Task ASaveAfterAFailedOneIsRefusedInTheSameTransaction(
        string failure,
        bool savepoint
    ) => SaveAfterAFailure(false, failure, savepoint);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresASaveAfterAFailedOneIsRefusedInTheSameTransaction()
    {
        await SaveAfterAFailure(true, "refusal", false);
        await SaveAfterAFailure(true, "refusal", true);
        await SaveAfterAFailure(true, "entries", false);
        await SaveAfterAFailure(true, "unaccepted", false);
    }

    [Fact]
    public Task ARecordSavedWithoutAcceptingItIsNotInsertedTwice() =>
        SaveUnaccepted(server: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARecordSavedWithoutAcceptingItIsNotInsertedTwice() =>
        SaveUnaccepted(server: true);

    // EF Core does not call the interceptors for a save that one of them
    // refuses before it begins.
    [Fact]
    public async Task ARefusedInsertLeavesNoEntryToALaterSave()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using var db = new AuditTestContext(
                With(f, new RefuseX(), false)
            );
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

    private static void Conflict(DbContext db) =>
        throw new DbUpdateConcurrencyException("Conflict.");

    private static async Task SaveAfterAFailure(
        bool server,
        string failure,
        bool savepoint
    )
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        DbContextOptions<AuditTestContext> options = failure switch
        {
            "refusal" => With(
                f,
                new SaveAgain(db => db.Add(new AuditNote())),
                true
            ),
            "conflict" => With(f, new SaveAgain(Conflict), true),
            "unaccepted" => With(f, new Nothing(), false),
            _ => With(f, new RefuseEntries(), false),
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using var db = new AuditTestContext(options);
            await using (
                IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await transaction.CreateSavepointAsync("before");
                db.Add(new AuditCounter { Name = "C-1" });
                await Assert.ThrowsAnyAsync<Exception>(() =>
                    db.SaveChangesAsync(failure != "unaccepted")
                );
                if (savepoint)
                {
                    await transaction.RollbackToSavepointAsync("before");
                }
                db.ChangeTracker.Clear();
                db.Add(new AuditBatch { Name = "B-1" });
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    Assert.Contains(
                        "roll back the whole transaction",
                        (
                            await Assert.ThrowsAsync<InvalidOperationException>(
                                () =>
                                    db.SaveChangesAsync()
                            )
                        ).Message,
                        StringComparison.Ordinal
                    );
                }
                await transaction.RollbackAsync();
            }
            await db.SaveChangesAsync();
            Assert.Empty(await db.Set<AuditCounter>().ToListAsync());
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Contains("B-1", entry.Payload, StringComparison.Ordinal);
    }

    // The key comes from the database, and the tracker still calls the record
    // new: a second save would insert it again, with one entry for two rows.
    private static async Task SaveUnaccepted(bool server)
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await using (
                IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync()
            )
            {
                db.Add(new AuditCounter { Name = "C-1" });
                foreach (bool accept in new[] { false, true })
                {
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        db.SaveChangesAsync(accept)
                    );
                }
                await transaction.RollbackAsync();
            }
            Assert.Empty(await f.EntriesAsync());

            // The rollback ends the refusal.
            await using IDbContextTransaction again =
                await db.Database.BeginTransactionAsync();
            await db.SaveChangesAsync();
            await again.CommitAsync();
            Assert.Equal(1, await db.Set<AuditCounter>().CountAsync());
        }
        Assert.Single(await f.EntriesAsync());
    }

    // The interceptor goes on without its save, also after a second attempt.
    private static async Task SaveTooEarly(bool server, bool sync, int attempts)
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        var again = new SaveAgain(db => db.Add(new AuditBatch { Name = "B-1" }))
        {
            Attempts = attempts,
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using var db = new AuditTestContext(With(f, again, true));
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            await SaveAsync(db, sync);
            await transaction.CommitAsync();
        }
        Assert.Equal(attempts, again.Refused);
        Assert.Equal(
            ["batch", "counter"],
            (await f.EntriesAsync())
                .Select(entry => entry.EntityType)
                .Order(StringComparer.Ordinal)
        );
    }

    private static async Task RolledBack(
        bool server,
        bool concurrency,
        bool pooled
    )
    {
        await using var f = new AuditFixture(server);
        await f.InitializeAsync();
        var again = new SaveAgain(
            concurrency
                ? Conflict
                : db => db.Add(new AuditBatch { Name = "B-1" })
        );
        var contexts = new PooledDbContextFactory<AuditTestContext>(
            With(f, again, true)
        );
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            AuditTestContext db = await contexts.CreateDbContextAsync();
            AuditTestContext first = db;
            await using (
                IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync()
            )
            {
                db.Add(new AuditCounter { Name = "C-1" });
                Exception? error = await Record.ExceptionAsync(() =>
                    db.SaveChangesAsync()
                );
                Assert.IsType(
                    concurrency
                        ? typeof(DbUpdateConcurrencyException)
                        : typeof(InvalidOperationException),
                    error
                );
                await transaction.RollbackAsync();
            }
            if (pooled)
            {
                await db.DisposeAsync();
                db = await contexts.CreateDbContextAsync();
                Assert.Same(first, db);
            }
            db.ChangeTracker.Clear();
            db.Add(new AuditBatch { Name = "B-2" });
            await db.SaveChangesAsync();
            await db.DisposeAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Contains("B-2", entry.Payload, StringComparison.Ordinal);
    }

    private static async Task SaveAsync(DbContext db, bool sync)
    {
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
    }

    private static async Task SaveInsideASave(bool server, bool sync)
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
            await using var db = new AuditTestContext(With(f, again, false));
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            await SaveAsync(db, sync);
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

    private static DbContextOptions<AuditTestContext> With(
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
        return options.Options;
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

    private sealed class Nothing : SaveChangesInterceptor;

    // Fails the save of the entries, once.
    private sealed class RefuseEntries : SaveChangesInterceptor
    {
        private bool _done;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                !_done
                && eventData
                    .Context!.ChangeTracker.Entries<AuditEntryRecord>()
                    .Any()
            )
            {
                _done = true;
                throw new InvalidOperationException("Refused.");
            }
            return ValueTask.FromResult(result);
        }
    }

    // Changes something and saves again, once, after the first save. With
    // attempts it catches the refusal and tries that many times.
    private sealed class SaveAgain(Action<DbContext> change)
        : SaveChangesInterceptor
    {
        public int Attempts { get; init; }

        public int Refused { get; private set; }

        public bool Done { get; private set; }

        public override int SavedChanges(
            SaveChangesCompletedEventData eventData,
            int result
        )
        {
            SaveAsync(eventData.Context!, true).GetAwaiter().GetResult();
            return result;
        }

        public override async ValueTask<int> SavedChangesAsync(
            SaveChangesCompletedEventData eventData,
            int result,
            CancellationToken cancellationToken = default
        )
        {
            await SaveAsync(eventData.Context!, false);
            return result;
        }

        private async Task SaveAsync(DbContext db, bool sync)
        {
            if (Done)
            {
                return;
            }
            Done = true;
            change(db);
            do
            {
                try
                {
                    await AuditCaptureSaveTests.SaveAsync(db, sync);
                }
                catch (InvalidOperationException) when (Refused < Attempts)
                {
                    Refused++;
                }
            } while (Refused > 0 && Refused < Attempts);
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
