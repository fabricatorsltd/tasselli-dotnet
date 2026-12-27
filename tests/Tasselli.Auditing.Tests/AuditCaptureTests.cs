using System.Data.Common;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed class AuditCaptureTests
{
    [Fact]
    public async Task CreateModifyAndDeleteRecordValuesByCaptureMode()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var batch = new AuditBatch
        {
            Name = "B-1",
            Quantity = 3,
            Secret = "pin-1234",
            Note = "confidential",
            Address = new AuditAddress { City = "Turin", Street = "Via Po" },
            Lines = [new AuditLine { Sku = "S1", Count = 1 }],
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(batch);
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditBatch row = await db.Set<AuditBatch>().SingleAsync();
                row.Name = "B-2";
                row.Address!.City = "Milan";
                row.Version = Guid.NewGuid();
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Remove(await db.Set<AuditBatch>().SingleAsync());
                await db.SaveChangesAsync();
            }
        }

        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(
            [AuditAction.Created, AuditAction.Modified, AuditAction.Deleted],
            entries.Select(entry => entry.Action)
        );
        Assert.All(entries, entry =>
        {
            Assert.Equal("batch", entry.EntityType);
            Assert.Equal("[\"" + batch.Id + "\"]", entry.EntityKey);
            Assert.Equal("Records:default", entry.ChainId);
            Assert.Equal("staff-1", entry.PerformedByKey);
            Assert.Equal("Ada Staff", entry.DisplayName);
            Assert.Equal(entry.ToContent().ComputeHash(), entry.ContentHash);
        });

        Dictionary<string, JsonElement> created = Fields(entries[0]);
        Assert.Equal("B-1", created["Name"].GetProperty("new").GetString());
        Assert.False(created["Name"].TryGetProperty("old", out _));
        Assert.Equal(
            "Turin",
            created["Address.City"].GetProperty("new").GetString()
        );
        Assert.Equal(
            "S1",
            created["Lines[\"" + batch.Lines[0].Id + "\"].Sku"]
                .GetProperty("new")
                .GetString()
        );
        Assert.Equal(
            "excluded",
            created["Secret"].GetProperty("capture").GetString()
        );
        Assert.False(created["Secret"].TryGetProperty("new", out _));
        Assert.DoesNotContain(
            "pin-1234",
            entries[0].Payload,
            StringComparison.Ordinal
        );
        Assert.Equal(
            "protected",
            created["Note"].GetProperty("capture").GetString()
        );
        Assert.DoesNotContain(
            "confidential",
            entries[0].Payload,
            StringComparison.Ordinal
        );
        JsonElement revealed = AuditPayload.Reveal(
            entries[0].Payload,
            AuditFixture.Protector,
            "default",
            "batch"
        );
        Assert.Equal(
            "confidential",
            revealed.GetProperty("Note").GetProperty("new").GetString()
        );

        Dictionary<string, JsonElement> modified = Fields(entries[1]);
        Assert.Equal(
            ["Address.City", "Name", "Version"],
            modified.Keys.Order(StringComparer.Ordinal)
        );
        Assert.Equal("B-1", modified["Name"].GetProperty("old").GetString());
        Assert.Equal("B-2", modified["Name"].GetProperty("new").GetString());
        Assert.Equal(
            "Turin",
            modified["Address.City"].GetProperty("old").GetString()
        );

        Dictionary<string, JsonElement> deleted = Fields(entries[2]);
        Assert.Equal("B-2", deleted["Name"].GetProperty("old").GetString());
        Assert.Equal(3, deleted["Quantity"].GetProperty("old").GetInt32());
        Assert.Equal(
            "Milan",
            deleted["Address.City"].GetProperty("old").GetString()
        );
        Assert.False(deleted["Name"].TryGetProperty("new", out _));
        Assert.Equal(
            3,
            entries.Select(entry => entry.TransactionId).Distinct().Count()
        );
    }

    [Fact]
    public async Task WithoutAutomaticDetectionOnlyDetectedChangesAreSavedAndAudited()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1", "B-2");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.ChangeTracker.AutoDetectChangesEnabled = false;
            List<AuditBatch> rows = await db.Set<AuditBatch>()
                .OrderBy(row => row.Name)
                .ToListAsync();
            rows[0].Name = "left-out";
            rows[1].Name = "B-9";
            db.Entry(rows[1]).DetectChanges();
            await db.SaveChangesAsync();
        }
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Assert.Equal(
                ["B-1", "B-9"],
                await db.Set<AuditBatch>()
                    .OrderBy(row => row.Name)
                    .Select(row => row.Name)
                    .ToListAsync()
            );
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(3, entries.Count);
        Assert.Equal(AuditAction.Modified, entries[^1].Action);
        Assert.Equal(
            "B-9",
            Fields(entries[^1])["Name"].GetProperty("new").GetString()
        );
    }

    [Fact]
    public async Task SameContextRetryWithoutAcceptingChangesWritesOneEntry()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditBatch { Name = "B-1" });
            await using (
                IDbContextTransaction attempt =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
                await attempt.RollbackAsync();
            }
            await using (
                IDbContextTransaction retry =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
                await retry.CommitAsync();
            }
            db.ChangeTracker.AcceptAllChanges();
            db.Add(new AuditNote { Text = "later" });
            await db.SaveChangesAsync();
        }
        Assert.Single(await f.EntriesAsync());
        await using AuditTestContext check = f.CreateDbContext();
        Assert.Single(await check.Set<AuditPendingRecord>().ToListAsync());
    }

    [Fact]
    public async Task OwnedOnlyChangeGivesTheOwnerAModifiedEntry()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(new AuditBatch { Name = "B-1" });
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditBatch row = await db.Set<AuditBatch>().SingleAsync();
                row.Lines.Add(new AuditLine { Sku = "S9", Count = 2 });
                await db.SaveChangesAsync();
            }
        }
        AuditEntryRecord entry = (await f.EntriesAsync())[^1];
        Assert.Equal(AuditAction.Modified, entry.Action);
        Assert.Contains(Fields(entry).Keys, name =>
            name.StartsWith("Lines[", StringComparison.Ordinal)
            && name.EndsWith("].Sku", StringComparison.Ordinal)
        );
    }

    [Fact]
    public async Task DisconnectedUpdateReloadsOldValuesFromTheDatabase()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("B-1");
        AuditBatch detached;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            detached = await db.Set<AuditBatch>().AsNoTracking().SingleAsync();
        }
        detached.Name = "B-2";
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Update(detached);
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = (await f.EntriesAsync())[^1];
        Dictionary<string, JsonElement> fields = Fields(entry);
        Assert.Equal("B-1", fields["Name"].GetProperty("old").GetString());
        Assert.Equal("B-2", fields["Name"].GetProperty("new").GetString());
        Assert.DoesNotContain("Quantity", fields.Keys);
        Assert.Equal("[\"" + ids[0] + "\"]", entry.EntityKey);
    }

    [Fact]
    public async Task DisconnectedUpdateWithANewConcurrencyTokenStillReloads()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        AuditBatch detached;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            detached = await db.Set<AuditBatch>().AsNoTracking().SingleAsync();
        }
        Guid seen = detached.Version;
        detached.Name = "B-2";
        detached.Version = Guid.NewGuid();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            // The usual optimistic pattern: the token's original value is the
            // one the client saw, its current value a new one.
            db.Update(detached).Property(row => row.Version).OriginalValue =
                seen;
            await db.SaveChangesAsync();
        }
        Dictionary<string, JsonElement> fields = Fields(
            (await f.EntriesAsync())[^1]
        );
        Assert.Equal("B-1", fields["Name"].GetProperty("old").GetString());
        Assert.Equal("B-2", fields["Name"].GetProperty("new").GetString());
        Assert.DoesNotContain("Quantity", fields.Keys);
    }

    [Fact]
    public async Task AttachThenModifyReloadsOldValues()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("B-1");
        Guid version;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            version = (
                await db.Set<AuditBatch>().AsNoTracking().SingleAsync()
            ).Version;
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            // A stub: only the key and the token are known, then one change.
            var stub = new AuditBatch
            {
                Id = ids[0],
                Name = "",
                Version = version,
            };
            db.Attach(stub);
            stub.Name = "B-2";
            await db.SaveChangesAsync();
        }
        Dictionary<string, JsonElement> fields = Fields(
            (await f.EntriesAsync())[^1]
        );
        Assert.Equal("B-1", fields["Name"].GetProperty("old").GetString());
        Assert.Equal("B-2", fields["Name"].GetProperty("new").GetString());
    }

    [Fact]
    public async Task TrackedQueriesAndSavedEntitiesAreNotDisconnected()
    {
        // Refuse fails any entity it would have to reload, so passing saves
        // prove these are known to come from the database.
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var batch = new AuditBatch { Name = "B-1" };
            db.Add(batch);
            await db.SaveChangesAsync();
            batch.Name = "B-2";
            await db.SaveChangesAsync();
            AuditBatch loaded = await db.Set<AuditBatch>()
                .SingleAsync(row => row.Id == batch.Id);
            loaded.Quantity = 5;
            await db.SaveChangesAsync();
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(
            "B-1",
            Fields(entries[1])["Name"].GetProperty("old").GetString()
        );
        Assert.Equal(
            0,
            Fields(entries[2])["Quantity"].GetProperty("old").GetInt32()
        );
    }

    [Fact]
    public async Task ADetachedThenReattachedEntityIsReloaded()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            db.Entry(batch).State = EntityState.Detached;
            batch.Name = "offline";
            db.Attach(batch);
            batch.Name = "B-2";
            await db.SaveChangesAsync();
        }
        Assert.Equal("B-1", OldName((await f.EntriesAsync())[^1]));
    }

    [Fact]
    public async Task AnAttachedEntityASaveDidNotWriteStaysUnknown()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch stub = await StubAsync(f, ids[0]);
            db.Attach(stub);
            db.Add(new AuditBatch { Name = "other" });
            await db.SaveChangesAsync();
            stub.Name = "B-2";
            await db.SaveChangesAsync();
        }
        Assert.Equal("B-1", OldName((await f.EntriesAsync())[^1]));
    }

    [Fact]
    public async Task APartialUpdateOfAStubLeavesItUnknown()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch stub = await StubAsync(f, ids[0]);
            db.Attach(stub);
            stub.Quantity = 5;
            await db.SaveChangesAsync();
            // Name was never written: its tracked value is still the stub's.
            stub.Name = "B-2";
            await db.SaveChangesAsync();
        }
        Assert.Equal("B-1", OldName((await f.EntriesAsync())[^1]));
    }

    [Fact]
    public async Task APooledContextForgetsWhatItsPreviousLeaseLoaded()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        PooledDbContextFactory<AuditTestContext> pool = f.PooledFactory();
        AuditBatch batch;
        AuditTestContext first;
        await using (AuditTestContext db = await pool.CreateDbContextAsync())
        {
            first = db;
            batch = await db.Set<AuditBatch>().SingleAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = await pool.CreateDbContextAsync();
            Assert.Same(first, db);
            db.Attach(batch);
            batch.Name = "B-2";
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

    [Fact]
    public async Task DisconnectedUpdateReloadsComplexTypeProperties()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        AuditSite site = new()
        {
            Name = "S-1",
            Spot = new() { City = "Rome" },
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(site);
                await db.SaveChangesAsync();
            }
            AuditSite detached;
            await using (AuditTestContext db = f.CreateDbContext())
            {
                detached = await db.Set<AuditSite>()
                    .AsNoTracking()
                    .SingleAsync();
            }
            detached.Spot.City = "Milan";
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Update(detached);
                await db.SaveChangesAsync();
            }
        }
        Dictionary<string, JsonElement> fields = Fields(
            (await f.EntriesAsync())[^1]
        );
        Assert.Equal(
            "Rome",
            fields["Spot.City"].GetProperty("old").GetString()
        );
        Assert.Equal(
            "Milan",
            fields["Spot.City"].GetProperty("new").GetString()
        );
        Assert.DoesNotContain("Name", fields.Keys);
    }

    [Fact]
    public async Task ARolledBackTransactionForgetsWhatItsSavesWrote()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();

            // Committed: still known.
            await using (
                IDbContextTransaction committed =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
                await committed.CommitAsync();
            }
            batch.Quantity = 1;
            await db.SaveChangesAsync();

            // Rolled back: the tracked values are no longer the database's.
            await using (
                IDbContextTransaction rolled =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-3";
                await db.SaveChangesAsync();
                await rolled.RollbackAsync();
            }
            batch.Quantity = 2;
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

    [Fact]
    public async Task DeletingAStubReloadsTheOldValuesFromTheDatabase()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        AuditCounter counter = await AddCounterAsync(f);
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Remove(
                new AuditCounter { Id = counter.Id, Version = counter.Version }
            );
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = (await f.EntriesAsync())[^1];
        Assert.Equal(AuditAction.Deleted, entry.Action);
        Dictionary<string, JsonElement> fields = Fields(entry);
        Assert.Equal("C-1", fields["Name"].GetProperty("old").GetString());
        Assert.Equal("t2", fields["Tenant"].GetProperty("old").GetString());

        // Attached first, then removed: still reloaded.
        counter = await AddCounterAsync(f);
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var stub = new AuditCounter
            {
                Id = counter.Id,
                Version = counter.Version,
            };
            db.Attach(stub);
            db.Remove(stub);
            await db.SaveChangesAsync();
        }
        Assert.Equal(
            "C-1",
            Fields((await f.EntriesAsync())[^1])["Name"]
                .GetProperty("old")
                .GetString()
        );
    }

    [Fact]
    public async Task DeletingAStubWithoutItsOwnedValuesIsRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var batch = new AuditBatch
        {
            Name = "B-1",
            Address = new AuditAddress { City = "Turin", Street = "Via Po" },
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(batch);
                await db.SaveChangesAsync();
            }

            // The stub cannot say what its owned values were.
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Remove(
                    new AuditBatch { Id = batch.Id, Version = batch.Version }
                );
                Assert.Equal(
                    AuditErrorCodes.DisconnectedUpdate,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }

            // Loaded with a tracking query, the owner and its owned values are
            // known and recorded.
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Remove(await db.Set<AuditBatch>().SingleAsync());
                await db.SaveChangesAsync();
            }
        }
        AuditEntryRecord entry = (await f.EntriesAsync())[^1];
        Assert.Equal(AuditAction.Deleted, entry.Action);
        Dictionary<string, JsonElement> fields = Fields(entry);
        Assert.Equal("B-1", fields["Name"].GetProperty("old").GetString());
        Assert.Equal(
            "Turin",
            fields["Address.City"].GetProperty("old").GetString()
        );
    }

    [Fact]
    public async Task DeletingAStubIsRefusedWhenConfigured()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        AuditCounter counter = await AddCounterAsync(f);
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Remove(
                new AuditCounter { Id = counter.Id, Version = counter.Version }
            );
            Assert.Equal(
                AuditErrorCodes.DisconnectedUpdate,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }

        // A loaded entity is known and is removed without a reload.
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Remove(await db.Set<AuditCounter>().SingleAsync());
            await db.SaveChangesAsync();
        }
        Assert.Equal(AuditAction.Deleted, (await f.EntriesAsync())[^1].Action);
    }

    [Fact]
    public async Task DerivedTypesOfAnAuditedRecordAreAudited()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var invoice = new AuditInvoice { Title = "I-1", Amount = 10 };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(invoice);
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                AuditInvoice row = await db.Set<AuditInvoice>().SingleAsync();
                row.Amount = 12;
                await db.SaveChangesAsync();
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                // A stub of the derived type is reloaded like any other.
                db.Remove(
                    new AuditInvoice
                    {
                        Id = invoice.Id,
                        Version = invoice.Version,
                    }
                );
                await db.SaveChangesAsync();
            }
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(
            [AuditAction.Created, AuditAction.Modified, AuditAction.Deleted],
            entries.Select(entry => entry.Action)
        );
        Assert.All(entries, entry =>
            Assert.Equal("document", entry.EntityType)
        );
        Assert.Equal(
            10,
            Fields(entries[1])["Amount"].GetProperty("old").GetInt32()
        );
        Assert.Equal(
            "I-1",
            Fields(entries[2])["Title"].GetProperty("old").GetString()
        );
    }

    [Fact]
    public async Task ATransactionDisposedWithoutCommitForgetsWhatItsSavesWrote()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            await using (
                IDbContextTransaction abandoned =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
            }
            // Another transaction committing on the same context does not
            // make the abandoned save's values known.
            await using (
                IDbContextTransaction next =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await next.CommitAsync();
            }
            batch.Quantity = 1;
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

    [Fact]
    public async Task AnExternalTransactionCommittingDoesNotPromoteAnAbandonedSave()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            await using (
                IDbContextTransaction abandoned =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
            }

            // A transaction the product opened on the connection and handed
            // to the context with UseTransaction.
            System.Data.Common.DbConnection connection =
                db.Database.GetDbConnection();
            await db.Database.OpenConnectionAsync();
            await using (
                System.Data.Common.DbTransaction external =
                    await connection.BeginTransactionAsync()
            )
            {
                await using IDbContextTransaction? used =
                    await db.Database.UseTransactionAsync(external);
                await used!.CommitAsync();
            }
            batch.Quantity = 1;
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

    // SQLite has no ambient transactions; PostgreSQL enlists by default.
    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAmbientTransactionThatDoesNotCompleteForgetsWhatItsSavesWrote()
    {
        await using var f = new AuditFixture(true, configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();

            // Completed: still known.
            using (
                var completed = new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
                completed.Complete();
            }
            batch.Quantity = 1;
            await db.SaveChangesAsync();

            // Not completed: the tracked values are no longer trusted.
            using (
                new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                batch.Name = "B-3";
                await db.SaveChangesAsync();
            }
            batch.Quantity = 2;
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

    [Fact]
    public async Task AnAmbientTransactionMakesItsSavesKnownOnlyWhenItCompletes()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1", "B-2");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = new(Ambient(f));
            AuditBatch first = await db.Set<AuditBatch>()
                .SingleAsync(batch => batch.Name == "B-1");
            AuditBatch second = await db.Set<AuditBatch>()
                .SingleAsync(batch => batch.Name == "B-2");

            // Completed: known once it commits.
            using (
                var completed = new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                first.Name = "B-1a";
                await db.SaveChangesAsync();
                completed.Complete();
            }
            first.Quantity = 1;
            await db.SaveChangesAsync();

            // Not completed: nothing the lease knew is trusted any more.
            using (
                new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                first.Name = "B-1b";
                await db.SaveChangesAsync();
            }
            second.Quantity = 2;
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

    [Fact]
    public async Task AnAmbientTransactionThatCommitsDoesNotPromoteAnAbortedOnesSave()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = new(Ambient(f));
            AuditBatch first = await db.Set<AuditBatch>().SingleAsync();
            using (
                new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                first.Name = "B-1a";
                await db.SaveChangesAsync();
            }
            using (
                var completed = new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                db.Add(new AuditBatch { Name = "B-2" });
                await db.SaveChangesAsync();
                completed.Complete();
            }
            first.Quantity = 1;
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

    [Fact]
    public async Task AnAmbientTransactionEndingAfterItsLeaseLeavesTheNextLeaseAlone()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1", "B-2");
        PooledDbContextFactory<AuditTestContext> pool = new(Ambient(f));
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            AuditTestContext db;
            AuditBatch second;
            using (
                new System.Transactions.TransactionScope(
                    System.Transactions.TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                AuditTestContext first;
                await using (
                    AuditTestContext lease = await pool.CreateDbContextAsync()
                )
                {
                    first = lease;
                    AuditBatch batch = await lease
                        .Set<AuditBatch>()
                        .SingleAsync(batch => batch.Name == "B-1");
                    batch.Name = "B-1a";
                    await lease.SaveChangesAsync();
                }
                db = await pool.CreateDbContextAsync();
                Assert.Same(first, db);
                second = await db.Set<AuditBatch>()
                    .SingleAsync(batch => batch.Name == "B-2");
            }

            // The aborted transaction belonged to the previous lease: what
            // this lease loaded stays known.
            await using (db)
            {
                second.Quantity = 1;
                await db.SaveChangesAsync();
            }
        }
    }

    [Fact]
    public async Task ASynchronousTransactionStartDropsAnAbandonedSave()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            await using (
                IDbContextTransaction abandoned =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
            }
#pragma warning disable CA1849 // the synchronous start is the path under test
            using (IDbContextTransaction next = db.Database.BeginTransaction())
            {
                next.Commit();
            }
#pragma warning restore CA1849
            batch.Quantity = 1;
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

    [Fact]
    public async Task ASynchronouslyUsedExternalTransactionDropsAnAbandonedSave()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            await using (
                IDbContextTransaction abandoned =
                    await db.Database.BeginTransactionAsync()
            )
            {
                batch.Name = "B-2";
                await db.SaveChangesAsync();
            }
            DbConnection connection = db.Database.GetDbConnection();
            await db.Database.OpenConnectionAsync();
            await using (
                DbTransaction external =
                    await connection.BeginTransactionAsync()
            )
            {
#pragma warning disable CA1849 // the synchronous use is the path under test
                using IDbContextTransaction? used = db.Database.UseTransaction(
                    external
                );
                used!.Commit();
#pragma warning restore CA1849
            }
            batch.Quantity = 1;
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

    [Fact]
    public async Task RollingBackToASavepointForgetsWhatItsSavesWrote()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch batch = await db.Set<AuditBatch>().SingleAsync();
            await using (
                IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await transaction.CreateSavepointAsync("before");
                batch.Name = "B-2";
                await db.SaveChangesAsync();
                await transaction.RollbackToSavepointAsync("before");
                await transaction.CommitAsync();
            }
            batch.Quantity = 1;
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

    [Fact]
    public async Task DisconnectedUpdateIsRefusedWhenConfigured()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        AuditBatch detached;
        await using (AuditTestContext db = f.CreateDbContext())
        {
            detached = await db.Set<AuditBatch>().AsNoTracking().SingleAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Update(detached);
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

    [Fact]
    public async Task ARecordThatAcceptsNoTokenIsReloaded()
    {
        await using var f = new AuditFixture();
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-audit-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var services = new ServiceCollection();
        services.AddSingleton<IAuditScope>(f.Scope);
        services.AddTasselliAuditTrail<AcceptedNoTokenContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        AcceptedNoTokenContext Open() =>
            new(
                new DbContextOptionsBuilder<AcceptedNoTokenContext>()
                    .UseSqlite("Data Source=" + path + ";Pooling=False")
                    .UseTasselliAuditTrail(provider)
                    .Options
            );
        try
        {
            var stored = new AcceptedNoTokenRecord
            {
                Name = "B-1",
                Quantity = 7,
            };
            using (f.Scope.RunAs(AuditFixture.Staff))
            {
                await using (AcceptedNoTokenContext db = Open())
                {
                    await db.Database.EnsureCreatedAsync();
                    db.Add(stored);
                    await db.SaveChangesAsync();
                }
                await using (AcceptedNoTokenContext db = Open())
                {
                    db.Update(
                        new AcceptedNoTokenRecord
                        {
                            Id = stored.Id,
                            Name = "B-2",
                            Quantity = 7,
                        }
                    );
                    await db.SaveChangesAsync();
                }
                await using (AcceptedNoTokenContext db = Open())
                {
                    db.Remove(new AcceptedNoTokenRecord { Id = stored.Id });
                    await db.SaveChangesAsync();
                }
            }
            await using AcceptedNoTokenContext read = Open();
            List<AuditEntryRecord> entries = await read.Set<AuditEntryRecord>()
                .AsNoTracking()
                .ToListAsync();
            Dictionary<string, JsonElement> changed = Fields(
                entries.Single(entry => entry.Action == AuditAction.Modified)
            );
            Assert.Equal("Name", Assert.Single(changed).Key);
            Assert.Equal("B-1", changed["Name"].GetProperty("old").GetString());
            Assert.Equal("B-2", changed["Name"].GetProperty("new").GetString());
            Dictionary<string, JsonElement> deleted = Fields(
                entries.Single(entry => entry.Action == AuditAction.Deleted)
            );
            Assert.Equal("B-2", deleted["Name"].GetProperty("old").GetString());
            Assert.Equal(7, deleted["Quantity"].GetProperty("old").GetInt32());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task ReloadModeRefusesAuditedTypesWithoutAConcurrencyToken()
    {
        var services = new ServiceCollection();
        services.AddTasselliAuditTrail<NoTokenContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-audit-" + Guid.NewGuid().ToString("N") + ".db"
        );
        try
        {
            await using var db = new NoTokenContext(
                new DbContextOptionsBuilder<NoTokenContext>()
                    .UseSqlite("Data Source=" + path + ";Pooling=False")
                    .UseTasselliAuditTrail(provider)
                    .Options
            );
            await db.Database.EnsureCreatedAsync();
            db.Add(new NoTokenRecord());
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    db.SaveChangesAsync()
                );
            Assert.Contains(
                "concurrency token",
                error.Message,
                StringComparison.Ordinal
            );
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task StoreGeneratedKeysNeedATransactionAndGetTheirRealKey()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(new AuditCounter { Name = "C-1" });
                Assert.Equal(
                    AuditErrorCodes.TransactionRequired,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }
            await using (AuditTestContext db = f.CreateDbContext())
            {
                Assert.False(await db.Set<AuditCounter>().AnyAsync());
                await using IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync();
                var counter = new AuditCounter { Name = "C-1" };
                db.Add(counter);
                await db.SaveChangesAsync();
                await transaction.CommitAsync();
                AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
                Assert.Equal("[" + counter.Id + "]", entry.EntityKey);
                Assert.Equal(
                    counter.Id,
                    Fields(entry)["Id"].GetProperty("new").GetInt32()
                );
                Assert.True(
                    await db.Set<AuditPendingRecord>()
                        .AnyAsync(row => row.EntryId == entry.Id)
                );
            }
        }
    }

    [Fact]
    public async Task RolledBackSaveLeavesNoEntry()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditBatch { Name = "B-1" });
            await db.SaveChangesAsync();
            await transaction.RollbackAsync();
        }
        Assert.Empty(await f.EntriesAsync());
    }

    [Fact]
    public async Task RetryAfterAConcurrencyFailureWritesOneEntryPerChange()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext first = f.CreateDbContext();
            await using AuditTestContext second = f.CreateDbContext();
            AuditBatch a = await first.Set<AuditBatch>().SingleAsync();
            AuditBatch b = await second.Set<AuditBatch>().SingleAsync();
            a.Name = "from-a";
            a.Version = Guid.NewGuid();
            await first.SaveChangesAsync();
            b.Name = "from-b";
            b.Version = Guid.NewGuid();
            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                second.SaveChangesAsync()
            );
            Assert.Empty(second.ChangeTracker.Entries<AuditEntryRecord>());
            Microsoft.EntityFrameworkCore.ChangeTracking.EntityEntry<AuditBatch> entry =
                second.Entry(b);
            entry.OriginalValues.SetValues(
                (await entry.GetDatabaseValuesAsync())!
            );
            await second.SaveChangesAsync();
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(3, entries.Count);
        Assert.Equal(
            "from-a",
            Fields(entries[2])["Name"].GetProperty("old").GetString()
        );
    }

    [Fact]
    public async Task MissingActorAndMissingReasonFailClosed()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await using (AuditTestContext db = f.CreateDbContext())
        {
            db.Add(new AuditBatch { Name = "B-1" });
            Assert.Equal(
                AuditErrorCodes.ActorMissing,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditTestContext db = f.CreateDbContext())
            {
                db.Add(new AuditRelease { Title = "R-1" });
                Assert.Equal(
                    AuditErrorCodes.ReasonRequired,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }
            using (
                f.Scope.Begin(
                    new AuditReason("release.approved", "QA sign-off"),
                    "release.approve"
                )
            )
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditRelease { Title = "R-1" });
                await db.SaveChangesAsync();
            }
        }
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Assert.False(await db.Set<AuditBatch>().AnyAsync());
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal("release.approved", entry.ReasonCode);
        Assert.Equal("QA sign-off", entry.ReasonText);
        Assert.Equal("release.approve", entry.Authority);
    }

    [Fact]
    public async Task ImpersonationRecordsTheStaffAsPerformerAndTheTargetAsOnBehalfOf()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var session = Guid.NewGuid();
        using (
            f.Scope.RunAs(
                AuditFixture.Staff with
                {
                    OnBehalfOfKey = "customer-9",
                    SessionId = session,
                }
            )
        )
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditBatch { Name = "B-1" });
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal("staff-1", entry.PerformedByKey);
        Assert.Equal("customer-9", entry.OnBehalfOfKey);
        Assert.Equal(session, entry.SessionId);
    }

    [Fact]
    public async Task PartitionsFollowTheRecordAndRefuseContextMismatches()
    {
        await using var f = new AuditFixture(tenants: true);
        await f.InitializeAsync();
        async Task<string?> SaveAsync(AuditActor actor, string tenant)
        {
            using (f.Scope.RunAs(actor))
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Name = "B", Tenant = tenant });
                try
                {
                    await db.SaveChangesAsync();
                    return null;
                }
                catch (AuditException error)
                {
                    return error.Code;
                }
            }
        }

        Assert.Null(await SaveAsync(AuditFixture.Staff, "t1"));
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync(AuditFixture.Staff, "t2")
        );
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync(AuditFixture.Staff with { ContextKey = null }, "t1")
        );
        Assert.Null(
            await SaveAsync(
                new AuditActor("job:nightly", AuditActorKind.Service),
                "t2"
            )
        );
        Assert.Equal(
            AuditErrorCodes.InvalidPartition,
            await SaveAsync(AuditFixture.Staff, "T2")
        );
        using (
            f.Scope.Begin(authority: "tenants.support", crossPartition: true)
        )
        {
            Assert.Null(await SaveAsync(AuditFixture.Staff, "t3"));
        }

        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            AuditBatch moved = await db.Set<AuditBatch>()
                .FirstAsync(row => row.Tenant == "t1");
            moved.Tenant = "t2";
            using (
                f.Scope.Begin(
                    authority: "tenants.support",
                    crossPartition: true
                )
            )
            {
                Assert.Equal(
                    AuditErrorCodes.PartitionChanged,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }
        }

        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(
            ["Records:t1", "Records:t2", "Records:t3"],
            entries.Select(entry => entry.ChainId)
        );
        Assert.Equal("tenants.support", entries[2].Authority);
        Assert.Equal(1, await f.SealAsync("Records:t1"));
        Assert.Equal(1, await f.SealAsync("Records:t2"));
        await using (AuditTestContext db = f.CreateDbContext())
        {
            Assert.All(await db.Set<AuditSealRecord>().ToListAsync(), seal =>
                Assert.Equal(1, seal.Sequence)
            );
        }
    }

    [Fact]
    public async Task ExplicitAppendCommitsWithTheNextSave()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await f.Trail.AppendAsync(
                db,
                new AuditEntryDraft(
                    AuditAction.Modified,
                    "document",
                    "[\"d-1\"]"
                )
                {
                    Changes =
                    [
                        new AuditFieldChange(
                            "Digest",
                            JsonSerializer.SerializeToElement("aa"),
                            JsonSerializer.SerializeToElement("bb"),
                            AuditFieldCapture.Plain
                        ),
                    ],
                    Reason = new AuditReason("bulk.fix"),
                },
                default
            );
            Assert.Empty(await f.EntriesAsync());
            db.Add(new AuditNote { Text = "unaudited" });
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal("document", entry.EntityType);
        Assert.Equal("bulk.fix", entry.ReasonCode);
        Assert.Equal(
            "bb",
            Fields(entry)["Digest"].GetProperty("new").GetString()
        );
    }

    [Fact]
    public async Task RegistrationAttachesTheInterceptorToFactoryContexts()
    {
        string path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-audit-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var services = new ServiceCollection();
        services.AddDbContextFactory<AuditTestContext>(options =>
            options.UseSqlite("Data Source=" + path + ";Pooling=False")
        );
        services.AddTasselliAuditTrail<AuditTestContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        try
        {
            IDbContextFactory<AuditTestContext> factory =
                provider.GetRequiredService<
                    IDbContextFactory<AuditTestContext>
                >();
            await using AuditTestContext db =
                await factory.CreateDbContextAsync();
            await db.Database.EnsureCreatedAsync();
            using (
                provider
                    .GetRequiredService<IAuditScope>()
                    .RunAs(AuditFixture.Staff)
            )
            {
                db.Add(new AuditBatch { Name = "B-1" });
                await db.SaveChangesAsync();
            }
            Assert.Equal(1, await db.Set<AuditEntryRecord>().CountAsync());
            Assert.Equal(1, await db.Set<AuditPendingRecord>().CountAsync());
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public async Task AFailedSaveDropsTheEntriesItAdded()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        List<Guid> ids = await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditBatch { Id = ids[0], Name = "copy" });
            Assert.Throws<DbUpdateException>(() => db.SaveChanges());
            Assert.Empty(db.ChangeTracker.Entries<AuditEntryRecord>());
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                db.SaveChangesAsync()
            );
            Assert.Empty(db.ChangeTracker.Entries<AuditEntryRecord>());
        }
    }

    [Fact]
    public async Task ASynchronousConcurrencyFailureDropsTheEntriesItAdded()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext first = f.CreateDbContext();
            await using AuditTestContext second = f.CreateDbContext();
            AuditBatch a = await first.Set<AuditBatch>().SingleAsync();
            AuditBatch b = await second.Set<AuditBatch>().SingleAsync();
            a.Name = "from-a";
            a.Version = Guid.NewGuid();
            await first.SaveChangesAsync();
            b.Name = "from-b";
            b.Version = Guid.NewGuid();
            Assert.Throws<DbUpdateConcurrencyException>(() =>
                second.SaveChanges()
            );
            Assert.Empty(second.ChangeTracker.Entries<AuditEntryRecord>());
        }
    }

    [Fact]
    public async Task ACanceledSaveDropsTheEntriesItAdded()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, new CancelingCommands());
            db.Add(new AuditBatch { Name = "B-1" });
            Assert.Throws<OperationCanceledException>(() => db.SaveChanges());
            Assert.Empty(db.ChangeTracker.Entries<AuditEntryRecord>());
            await Assert.ThrowsAsync<OperationCanceledException>(() =>
                db.SaveChangesAsync()
            );
            Assert.Empty(db.ChangeTracker.Entries<AuditEntryRecord>());
        }
    }

    [Fact]
    public async Task CaptureTurnedOffWritesNoEntry()
    {
        await using var f = new AuditFixture(register: services =>
            services.AddSingleton<IAuditCapturePolicy>(new CaptureOff())
        );
        await f.InitializeAsync();
        await f.AddBatchesAsync("B-1");
        Assert.Empty(await f.EntriesAsync());
        await using AuditTestContext db = f.CreateDbContext();
        Assert.Equal("B-1", (await db.Set<AuditBatch>().SingleAsync()).Name);
    }

    [Fact]
    public async Task StoreGeneratedKeysWithoutAcceptingChangesAreRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            Assert.Contains(
                "acceptAllChangesOnSuccess",
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        db.SaveChangesAsync(acceptAllChangesOnSuccess: false)
                    )
                ).Message,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task AFailedEntrySaveForAStoreGeneratedKeyDropsItsEntries()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var failing = new FailingEntrySave();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = With(f, failing);
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(new AuditCounter { Name = "C-1" });
            Assert.Same(
                failing.Error,
                Assert.Throws<InvalidOperationException>(() => db.SaveChanges())
            );
            Assert.Empty(db.ChangeTracker.Entries<AuditEntryRecord>());
        }
    }

    [Fact]
    public async Task AComplexValueMarkedModifiedUnchangedIsDisconnected()
    {
        await using var f = new AuditFixture(configure: options =>
            options.DisconnectedUpdates = AuditDisconnectedUpdates.Refuse
        );
        await using (AuditShapeContext db = Shape(f))
        {
            await db.Database.EnsureCreatedAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditShapeContext db = Shape(f))
            {
                db.Add(new AuditPlace { Name = "P-1" });
                await db.SaveChangesAsync();
            }
            await using AuditShapeContext update = Shape(f);
            AuditPlace place = await update.Set<AuditPlace>().SingleAsync();
            place.Spot.City = "Rome";
            await update.SaveChangesAsync();
            update
                .Entry(place)
                .ComplexProperty(row => row.Spot)
                .Property(spot => spot.City)
                .IsModified = true;
            Assert.Equal(
                AuditErrorCodes.DisconnectedUpdate,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        update.SaveChangesAsync()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task NestedComplexAndComputedValuesAreRecorded()
    {
        await using var f = new AuditFixture();
        await using (AuditShapeContext db = Shape(f))
        {
            await db.Database.EnsureCreatedAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditShapeContext db = Shape(f))
            {
                var place = new AuditPlace { Name = "P-1" };
                place.Spot.Zone.Code = "Z1";
                db.Add(place);
                await db.SaveChangesAsync();
            }
            await using (AuditShapeContext db = Shape(f))
            {
                (await db.Set<AuditPlace>().SingleAsync()).Name = "P-2";
                await db.SaveChangesAsync();
            }
        }
        await using AuditShapeContext check = Shape(f);
        List<AuditEntryRecord> entries = await check
            .Set<AuditEntryRecord>()
            .ToListAsync();
        Dictionary<string, JsonElement> created = Fields(
            entries.Single(entry => entry.Action == AuditAction.Created)
        );
        Dictionary<string, JsonElement> modified = Fields(
            entries.Single(entry => entry.Action == AuditAction.Modified)
        );
        Assert.Equal(
            "Z1",
            created["Spot.Zone.Code"].GetProperty("new").GetString()
        );
        Assert.True(
            created["Shout"].GetProperty("storeGenerated").GetBoolean()
        );
        Assert.True(
            modified["Shout"].GetProperty("storeGenerated").GetBoolean()
        );
    }

    [Fact]
    public async Task AProviderValueJsonCannotWriteIsAnInvalidValue()
    {
        await using var f = new AuditFixture();
        await using AuditShapeContext db = Shape(f);
        await db.Database.EnsureCreatedAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            db.Add(new AuditPlace { Code = UnwritableCode.Value });
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task AnEnumLabelThatThrowsIsAnInvalidValue()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditLedger { Status = (LedgerStatus)7 });
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
    }

    [Fact]
    public async Task AReasonRequiredOnModifyAndDeleteIsNotNeededToCreate()
    {
        await using var f = new AuditFixture();
        await using (AuditShapeContext db = Shape(f))
        {
            await db.Database.EnsureCreatedAsync();
        }
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using (AuditShapeContext db = Shape(f))
            {
                db.Add(new AuditMemo { Text = "M-1" });
                await db.SaveChangesAsync();
            }
            await using (AuditShapeContext db = Shape(f))
            {
                (await db.Set<AuditMemo>().SingleAsync()).Text = "M-2";
                Assert.Equal(
                    AuditErrorCodes.ReasonRequired,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }
        }
    }

    [Fact]
    public async Task AnUntypedOptionsBuilderGetsTheInterceptorToo()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        DbContextOptionsBuilder builder =
            new DbContextOptionsBuilder<AuditTestContext>().UseSqlite(
                "Data Source=" + f.Path + ";Pooling=False"
            );
        Assert.Same(builder, builder.UseTasselliAuditTrail(f.Services));
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using var db = new AuditTestContext(
                (DbContextOptions<AuditTestContext>)builder.Options
            );
            db.Add(new AuditBatch { Name = "B-1" });
            await db.SaveChangesAsync();
        }
        Assert.Equal("batch", Assert.Single(await f.EntriesAsync()).EntityType);
    }

    [Fact]
    public async Task AnActorOutsideItsLimitsIsRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        foreach (
            AuditActor actor in new[]
            {
                AuditFixture.Staff with
                {
                    SubjectKey = new string('s', 129),
                },
                AuditFixture.Staff with
                {
                    Kind = (AuditActorKind)99,
                },
            }
        )
        {
            using (f.Scope.RunAs(actor))
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Name = "B-1" });
                Assert.Equal(
                    AuditErrorCodes.InvalidValue,
                    (
                        await Assert.ThrowsAsync<AuditException>(() =>
                            db.SaveChangesAsync()
                        )
                    ).Code
                );
            }
        }
        Assert.Empty(await f.EntriesAsync());
    }

    [Fact]
    public async Task AnExplicitDraftOutsideTheEntryLimitsIsRefused()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            foreach (
                AuditEntryDraft draft in new[]
                {
                    new AuditEntryDraft(
                        AuditAction.Modified,
                        "document",
                        new string('k', 257)
                    ),
                    new AuditEntryDraft(
                        AuditAction.Annotated,
                        "document",
                        "[\"d-1\"]"
                    ),
                    // Switch entries are written by IAuditCaptureSwitch only.
                    new AuditEntryDraft(
                        AuditAction.Modified,
                        AuditCaptureSwitches.EntityType,
                        "[\"d-1\"]"
                    ),
                }
            )
            {
                Assert.Equal(
                    AuditErrorCodes.InvalidValue,
                    (
                        await Assert.ThrowsAsync<AuditException>(async () =>
                            await f.Trail.AppendAsync(db, draft, default)
                        )
                    ).Code
                );
            }
            await db.SaveChangesAsync();
        }
        Assert.Empty(await f.EntriesAsync());
    }

    [Fact]
    public async Task AnExplicitDraftWithCaptureTurnedOffWritesNoEntry()
    {
        await using var f = new AuditFixture(register: services =>
            services.AddSingleton<IAuditCapturePolicy>(new CaptureOff())
        );
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await f.Trail.AppendAsync(
                db,
                new AuditEntryDraft(
                    AuditAction.Modified,
                    "document",
                    "[\"d-1\"]"
                ),
                default
            );
            await db.SaveChangesAsync();
        }
        Assert.Empty(await f.EntriesAsync());
    }

    [Fact]
    public async Task AnActorAtItsLimitsIsAccepted()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        AuditActor actor = AuditFixture.Staff with
        {
            SubjectKey = new string('s', 128),
            OnBehalfOfKey = new string('o', 128),
            DisplayName = new string('d', 256),
        };
        using (f.Scope.RunAs(actor))
        {
            await using AuditTestContext db = f.CreateDbContext();
            db.Add(new AuditBatch { Name = "B-1" });
            await db.SaveChangesAsync();
        }
        AuditEntryRecord entry = Assert.Single(await f.EntriesAsync());
        Assert.Equal(
            (actor.SubjectKey, actor.OnBehalfOfKey, actor.DisplayName),
            (entry.PerformedByKey, entry.OnBehalfOfKey, entry.DisplayName)
        );
    }

    [Fact]
    public async Task AnExplicitDraftAtTheEntryLimitsIsAccepted()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        var draft = new AuditEntryDraft(
            AuditAction.Modified,
            new string('e', 256),
            new string('k', 256)
        )
        {
            Reason = new AuditReason(
                new string('c', AuditReason.MaximumCodeLength),
                new string('t', AuditReason.MaximumTextLength)
            ),
            Authority = new string('a', 256),
        };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            foreach (string correlation in new[] { new string('r', 64), "r-1" })
            {
                using (f.Scope.Begin(correlationId: correlation))
                {
                    await f.Trail.AppendAsync(db, draft, default);
                }
            }
            using (f.Scope.Begin(correlationId: new string('r', 65)))
            {
                Assert.Equal(
                    AuditErrorCodes.InvalidValue,
                    (
                        await Assert.ThrowsAsync<AuditException>(async () =>
                            await f.Trail.AppendAsync(db, draft, default)
                        )
                    ).Code
                );
            }
            await db.SaveChangesAsync();
        }
        List<AuditEntryRecord> entries = await f.EntriesAsync();
        Assert.Equal(2, entries.Count);
        Assert.All(entries, entry =>
        {
            Assert.Equal(draft.EntityType, entry.EntityType);
            Assert.Equal(draft.EntityKey, entry.EntityKey);
            Assert.Equal(draft.Authority, entry.Authority);
            Assert.Equal(draft.Reason!.Code, entry.ReasonCode);
            Assert.Equal(draft.Reason.Text, entry.ReasonText);
        });
        Assert.Equal(
            [64, 3],
            entries
                .Select(entry => entry.CorrelationId!.Length)
                .OrderDescending()
        );
    }

    [Fact]
    public async Task AKeyOfUpTo256CharactersIsRecorded()
    {
        await using var f = new AuditFixture();
        await using (AuditCodeContext db = Codes(f))
        {
            await db.Database.EnsureCreatedAsync();
        }
        // ["..."] adds four characters around the key.
        string key = new('c', 252);
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditCodeContext db = Codes(f);
            db.Add(new AuditCode { Id = key });
            await db.SaveChangesAsync();
            db.Add(new AuditCode { Id = key + "c" });
            Assert.Equal(
                AuditErrorCodes.InvalidValue,
                (
                    await Assert.ThrowsAsync<AuditException>(() =>
                        db.SaveChangesAsync()
                    )
                ).Code
            );
        }
        await using AuditCodeContext check = Codes(f);
        Assert.Equal(
            "[\"" + key + "\"]",
            (await check.Set<AuditEntryRecord>().SingleAsync()).EntityKey
        );
    }

    [Fact]
    public void ATableNameOf128CharactersIsAccepted()
    {
        var builder = new ModelBuilder();
        builder.ApplyConfiguration(
            new AuditEntryConfiguration(table: new string('t', 128))
        );
        Assert.Equal(
            new string('t', 128),
            builder
                .Model.FindEntityType(typeof(AuditEntryRecord))!
                .GetTableName()
        );
    }

    [Fact]
    public void ATableNameLongerThan128IsRefused()
    {
        Assert.Equal(
            "table",
            Assert
                .Throws<ArgumentException>(() =>
                    new ModelBuilder().ApplyConfiguration(
                        new AuditEntryConfiguration(table: new string('t', 129))
                    )
                )
                .ParamName
        );
    }

    [Fact]
    public void TheSnapshotListsNestedComplexProperties()
    {
        using var db = new AuditShapeContext(
            new DbContextOptionsBuilder<AuditShapeContext>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        Assert.Contains(
            "  Spot.Zone.Code plain\n",
            AuditModelSnapshot.Describe(db.Model),
            StringComparison.Ordinal
        );
    }

    internal static Dictionary<string, JsonElement> Fields(
        AuditEntryRecord entry
    )
    {
        using var document = JsonDocument.Parse(entry.Payload);
        return document
            .RootElement.EnumerateArray()
            .ToDictionary(
                field => field.GetProperty("name").GetString()!,
                field => field.Clone(),
                StringComparer.Ordinal
            );
    }

    private static AuditTestContext With(
        AuditFixture f,
        IInterceptor interceptor
    ) =>
        new(
            new DbContextOptionsBuilder<AuditTestContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .UseTasselliAuditTrail(f.Services)
                .AddInterceptors(interceptor)
                .Options
        );

    private static AuditShapeContext Shape(AuditFixture f) =>
        new(
            new DbContextOptionsBuilder<AuditShapeContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .UseTasselliAuditTrail(f.Services)
                .Options
        );

    private static AuditCodeContext Codes(AuditFixture f) =>
        new(
            new DbContextOptionsBuilder<AuditCodeContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .UseTasselliAuditTrail(f.Services)
                .Options
        );

    // SQLite cannot enlist: the ambient transaction only drives the tracker.
    private static DbContextOptions<AuditTestContext> Ambient(AuditFixture f) =>
        new DbContextOptionsBuilder<AuditTestContext>()
            .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
            .UseTasselliAuditTrail(f.Services)
            .ConfigureWarnings(warnings =>
                warnings.Ignore(RelationalEventId.AmbientTransactionWarning)
            )
            .Options;

    private static async Task<AuditCounter> AddCounterAsync(AuditFixture f)
    {
        var counter = new AuditCounter { Tenant = "t2", Name = "C-1" };
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(counter);
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        return counter;
    }

    private static async Task<AuditBatch> StubAsync(AuditFixture f, Guid id)
    {
        await using AuditTestContext db = f.CreateDbContext();
        Guid version = await db.Set<AuditBatch>()
            .Where(row => row.Id == id)
            .Select(row => row.Version)
            .SingleAsync();
        return new AuditBatch
        {
            Id = id,
            Name = "",
            Version = version,
        };
    }

    private static string? OldName(AuditEntryRecord entry) =>
        Fields(entry)["Name"].GetProperty("old").GetString();

    private sealed class CaptureOff : IAuditCapturePolicy
    {
        public ValueTask<bool> IsEnabledAsync(
            string partition,
            string entityType,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(false);
    }

    // Cancels every command, after the audit interceptor added its rows.
    private sealed class CancelingCommands : DbCommandInterceptor
    {
        public override InterceptionResult<DbDataReader> ReaderExecuting(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result
        ) => throw new OperationCanceledException();

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        ) => throw new OperationCanceledException();
    }

    // Fails the save that writes entries: for a store-generated key, the
    // second save after the insert.
    private sealed class FailingEntrySave : SaveChangesInterceptor
    {
        public InvalidOperationException Error { get; } =
            new("The entry save failed.");

        public override InterceptionResult<int> SavingChanges(
            DbContextEventData eventData,
            InterceptionResult<int> result
        ) =>
            eventData
                .Context!.ChangeTracker.Entries<AuditEntryRecord>()
                .Any(entry => entry.State == EntityState.Added)
                ? throw Error
                : result;
    }
}

[AuditedRecord]
internal sealed class NoTokenRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
}

[AuditedRecord]
internal sealed class AcceptedNoTokenRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public int Quantity { get; set; }
}

internal sealed class AcceptedNoTokenContext(
    DbContextOptions<AcceptedNoTokenContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder
            .Entity<AcceptedNoTokenRecord>()
            .IsAuditedRecord(options =>
                options.ReloadWithoutConcurrencyToken()
            );
    }
}

// One record accepts to have no token, the other one forgot it.
internal sealed class MixedTokenContext(
    DbContextOptions<MixedTokenContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder
            .Entity<AcceptedNoTokenRecord>()
            .IsAuditedRecord(options =>
                options.ReloadWithoutConcurrencyToken()
            );
        modelBuilder.Entity<NoTokenRecord>().IsAuditedRecord();
    }
}

internal sealed class NoTokenContext(DbContextOptions<NoTokenContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<NoTokenRecord>().IsAuditedRecord();
    }
}

[AuditedRecord]
internal sealed class AuditPlace
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Name { get; set; } = "";
    public string? Shout { get; set; }
    public string Code { get; set; } = "";
    public AuditPlaceSpot Spot { get; set; } = new();
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditPlaceSpot
{
    public string City { get; set; } = "";
    public string Street { get; set; } = "";
    public AuditPlaceZone Zone { get; set; } = new();
}

internal sealed class AuditPlaceZone
{
    public string Code { get; set; } = "";
}

[AuditedRecord]
internal sealed class AuditMemo
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Text { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

// Gives one value a provider form System.Text.Json refuses to write.
internal sealed class UnwritableCode()
    : ValueConverter<string, string>(value => value, value => value)
{
    public const string Value = "unwritable";

    public override Func<object?, object?> ConvertToProvider =>
        value => value is Value ? typeof(string) : value;
}

[AuditedRecord]
internal sealed class AuditCode
{
    public string Id { get; set; } = "";
    public Guid Version { get; set; } = Guid.NewGuid();
}

internal sealed class AuditCodeContext(
    DbContextOptions<AuditCodeContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<AuditCode>(code =>
        {
            code.Property(row => row.Version).IsConcurrencyToken();
            code.IsAuditedRecord(options => options.EntityType("code"));
        });
    }
}

internal sealed class AuditShapeContext(
    DbContextOptions<AuditShapeContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliAuditTables();
        modelBuilder.Entity<AuditPlace>(place =>
        {
            place.Property(row => row.Version).IsConcurrencyToken();
            place
                .Property(row => row.Shout)
                .HasComputedColumnSql("upper(\"Name\")");
            place.Property(row => row.Code).HasConversion(new UnwritableCode());
            place.ComplexProperty(
                row => row.Spot,
                spot => spot.ComplexProperty(row => row.Zone)
            );
            place.IsAuditedRecord(options => options.EntityType("place"));
        });
        modelBuilder.Entity<AuditMemo>(memo =>
        {
            memo.Property(row => row.Version).IsConcurrencyToken();
            memo.IsAuditedRecord(options =>
                options
                    .EntityType("memo")
                    .ReasonRequired(AuditReasonRequirement.OnModifyAndDelete)
            );
        });
    }
}
