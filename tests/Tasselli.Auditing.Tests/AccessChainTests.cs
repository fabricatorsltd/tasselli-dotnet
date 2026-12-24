using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

public sealed partial class AccessChainTests
{
    // Pins the canonical access encoding (format 1); a change is a breaking
    // change of every sealed access chain.
    private const string GoldenAccessHash =
        "5023c9e35b515e98770e605916d2f6922a264056247681c837fdfc94eb4ea2af";

    [Fact]
    public Task EventsAreChainedSealedExportedAndVerified() =>
        ChainedSealedExportedAndVerified(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresEventsAreChainedSealedExportedAndVerified() =>
        ChainedSealedExportedAndVerified(true);

    [Fact]
    public async Task ChainRowsCommitWithTheirEventOrNotAtAll()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        f.Failure.Enabled = true;
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.LoginAsync()
            );
        }
        Assert.True(f.Failure.Fired);
        await using AccessChainContext db = f.CreateDbContext();
        Assert.False(
            await db.Set<AuthenticationAuditRecord>()
                .AnyAsync(row =>
                    row.EventCode == "Authentication.SessionCreated"
                )
        );
        Assert.Equal(
            await db.Set<AuthenticationAuditRecord>().CountAsync(),
            await db.Set<AuthenticationAuditChainRecord>().CountAsync()
        );
        Assert.Equal(
            await db.Set<AuthenticationAuditRecord>().CountAsync(),
            await db.Set<AccessPendingRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task EditsAfterAndBeforeSealingAreDetected()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.SealAsync();
        Assert.True((await f.VerifyAsync()).IsValid);

        // After sealing: the event code of a sealed row is rewritten.
        Guid sealedId = (await f.AuditsAsync())[0].Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AuthenticationAuditRecord>()
                .Where(row => row.Id == sealedId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.EventCode, "Forged.Event")
                );
        }
        AuditVerificationReport altered = await f.VerifyAsync();
        Assert.Contains(altered.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
            && issue.EntryId == sealedId
        );

        // Before sealing: the actor of a pending row is rewritten; the sealer
        // links the recomputed hash and records the mismatch.
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await f.FailAsync();
        Guid pendingId = (await f.AuditsAsync())[^1].Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AuthenticationAuditRecord>()
                .Where(row => row.Id == pendingId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ActorKey, "mallory")
                );
        }
        await f.SealAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            AccessSealRecord seal = await db.Set<AccessSealRecord>()
                .SingleAsync(row => row.AuditId == pendingId);
            Assert.Equal(AuditSealStatus.ContentMismatch, seal.Status);
        }
        Assert.Contains((await f.VerifyAsync()).Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentMismatch
            && issue.EntryId == pendingId
        );
    }

    [Fact]
    public async Task PruningAndErasureKeepTheChainVerifiable()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await f.LoginAsync();
        }
        List<AuthenticationAccessContextRecord> contexts =
            await f.ContextsAsync();
        Assert.NotEmpty(contexts);
        foreach (AuthenticationAccessContextRecord context in contexts)
        {
            AuthenticationAuditChainRecord chain = await f.ChainAsync(
                context.AuditId
            );
            Assert.Equal(context.Commitment, chain.Commitment);
            Assert.Equal(context.SessionId, chain.SessionId);
        }
        await f.SealAsync();

        await f.Store.EraseAccessContextAsync(
            f.Subject,
            null,
            f.Clock.GetUtcNow(),
            default
        );
        Assert.Empty(await f.ContextsAsync());
        await f.SealAsync();
        // The erased chain still links to its checkpoints: the sealer signs
        // its head and the whole chain is authenticated.
        Assert.NotNull(await f.SignHeadAsync());
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid, string.Join(",", report.Issues));
        Assert.Equal(0, report.UnsignedTail);
        Assert.Equal((await f.AuditsAsync()).Count, report.EntriesChecked);
    }

    [Fact]
    public async Task ExpiredContextPruningKeepsTheChainVerifiable()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await f.LoginAsync();
        }
        await f.SealAsync();
        Assert.True(
            await f.Store.PruneAccessContextAsync(
                f.Clock.GetUtcNow() + TimeSpan.FromDays(181),
                100,
                default
            ) > 0
        );
        Assert.Empty(await f.ContextsAsync());
        Assert.True((await f.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task RefreshEventsCanBeLeftOutOfTheChainAndTheBackfill()
    {
        await using var f = AccessChainFixture.WithContext(chain: options =>
            options.ChainRefreshEvents = false
        );
        await f.InitializeAsync();
        SessionGrant grant = await f.LoginAsync();
        await f.RefreshAsync(grant);
        AuthenticationAuditRecord refreshed = Assert.Single(
            await f.AuditsAsync(),
            row => row.EventCode == AccessChainOptions.RefreshEventCode
        );
        await using (AccessChainContext db = f.CreateDbContext())
        {
            Assert.False(
                await db.Set<AuthenticationAuditChainRecord>()
                    .AnyAsync(row => row.AuditId == refreshed.Id)
            );
            Assert.Equal(
                (await f.AuditsAsync()).Count - 1,
                await db.Set<AuthenticationAuditChainRecord>().CountAsync()
            );
        }
        f.Clock.Advance(TimeSpan.FromHours(2));
        Assert.Equal(0, await f.BackfillAsync());

        // Included by default.
        await using var included = AccessChainFixture.WithContext();
        await included.InitializeAsync();
        await included.RefreshAsync(await included.LoginAsync());
        Guid id = Assert
            .Single(await included.AuditsAsync(), row =>
                row.EventCode == AccessChainOptions.RefreshEventCode
            )
            .Id;
        Assert.Equal("Access:default", (await included.ChainAsync(id)).ChainId);
    }

    [Fact]
    public async Task BackfillHonoursTheMarginSkipsDuplicatesAndRecordsTheRun()
    {
        await using var f = AccessChainFixture.WithContext(
            resolver: new SubjectPartitionResolver()
        );
        await f.InitializeAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        string key = AuthenticationRules.SubjectKey(f.Subject);
        AuthenticationAuditRecord Old(int minutes) =>
            new()
            {
                Id = Guid.NewGuid(),
                AuthorityHash = AuthenticationRules.Hash("cloud"),
                AccountKey = key,
                EventCode = "Authentication.PasswordRejected",
                OccurredUtcTicks = (
                    now - TimeSpan.FromMinutes(minutes)
                ).UtcTicks,
            };
        AuthenticationAuditRecord[] legacy =
        [
            Old(180),
            Old(120),
            Old(90),
            Old(30),
        ];
        await using (AccessChainContext db = f.CreateDbContext())
        {
            db.AddRange(legacy);
            await db.SaveChangesAsync();
        }

        // Another node chains the second row while the first page is saved.
        f.Race.Target = legacy[1];
        f.Race.Factory = f;
        Assert.Equal(2, await f.BackfillAsync());
        Assert.True(f.Race.Fired);

        await using (AccessChainContext db = f.CreateDbContext())
        {
            List<AuthenticationAuditChainRecord> chains =
                await db.Set<AuthenticationAuditChainRecord>().ToListAsync();
            Assert.Equal(
                legacy.Take(3).Select(row => row.Id).Order(),
                chains
                    .Where(row => legacy.Any(item => item.Id == row.AuditId))
                    .Select(row => row.AuditId)
                    .Order()
            );
            Assert.All(
                chains.Where(row =>
                    row.AuditId == legacy[0].Id || row.AuditId == legacy[2].Id
                ),
                row => Assert.Equal("Access:p-" + key[..8], row.ChainId)
            );
            AuthenticationAuditRecord run =
                await db.Set<AuthenticationAuditRecord>()
                    .SingleAsync(row =>
                        row.EventCode
                        == EfStrongAuthenticationStore<AccessChainContext>.AccessChainBackfilled
                    );
            Assert.True(
                await db.Set<AuthenticationAuditChainRecord>()
                    .AnyAsync(row => row.AuditId == run.Id)
            );
        }
        // A second run finds nothing left before the margin.
        Assert.Equal(0, await f.BackfillAsync());
        await f.SealAsync("Access:p-" + key[..8]);
        Assert.True((await f.VerifyAsync("Access:p-" + key[..8])).IsValid);
    }

    [Fact]
    public async Task TheResolverPartitionsEventsBySubject()
    {
        await using var f = AccessChainFixture.WithContext(
            resolver: new SubjectPartitionResolver()
        );
        await f.InitializeAsync();
        await f.LoginAsync();
        string key = AuthenticationRules.SubjectKey(f.Subject);
        await using AccessChainContext db = f.CreateDbContext();
        Assert.All(
            await db.Set<AuthenticationAuditChainRecord>().ToListAsync(),
            row => Assert.Equal("Access:p-" + key[..8], row.ChainId)
        );
    }

    [Fact]
    public async Task AHostWithTheAccessContextAndNoChainWritesNoChainRows()
    {
        await using var f = new AccessContextFixture();
        await f.InitializeAsync();
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await f.LoginAsync(null);
        }
        Assert.NotEmpty(await f.ContextRowsAsync());
        await using var connection = new SqliteConnection(
            "Data Source=" + f.Path + ";Pooling=False"
        );
        await connection.OpenAsync();
        await using SqliteCommand command = connection.CreateCommand();
        command.CommandText =
            "SELECT count(*) FROM sqlite_master WHERE name LIKE 'access_%' OR name = 'authentication_audit_chain'";
        Assert.Equal(0L, (long)(await command.ExecuteScalarAsync())!);
    }

    [Fact]
    public async Task AHostWithTheChainAndNoAccessContextChainsANullCommitment()
    {
        await using var f = AccessChainFixture.WithoutContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await using (AccessChainOnlyContext db = f.CreateDbContext())
        {
            List<AuthenticationAuditChainRecord> chains =
                await db.Set<AuthenticationAuditChainRecord>().ToListAsync();
            Assert.NotEmpty(chains);
            Assert.All(chains, row => Assert.Null(row.Commitment));
        }
        await f.SealAsync();
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid);
        Assert.Equal((await f.AuditsAsync()).Count, report.EntriesChecked);
    }

    [Fact]
    public async Task InspectionsDuringImpersonationNameTheStaffMemberPresent()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        string staff = AuthenticationRules.SubjectKey(
            new("cloud", TestUserIds.Of("staff-1"))
        );
        string target = AuthenticationRules.SubjectKey(f.Subject);
        await new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        ).RecordAsync(
            new AuditInspection(
                AuditInspection.Verified,
                "Access:default",
                1,
                4
            )
            {
                SubjectKey = staff,
                OnBehalfOfKey = target,
            },
            default
        );
        await using AccessChainContext db = f.CreateDbContext();
        AuthenticationAuditRecord row =
            await db.Set<AuthenticationAuditRecord>()
                .SingleAsync(item =>
                    item.EventCode == AuditInspection.Verified
                );
        // As every impersonation row: the impersonated account, acted on by
        // the staff member present.
        Assert.Equal(target, row.AccountKey);
        Assert.Equal(staff, row.ActorKey);
        AuthenticationAuditInspectionRecord details =
            await db.Set<AuthenticationAuditInspectionRecord>()
                .SingleAsync(item => item.AuditId == row.Id);
        Assert.Equal(staff, details.PerformedByKey);
        Assert.Equal(target, details.OnBehalfOfKey);
    }

    [Fact]
    public async Task AccessMaintenanceRequeuesOrphansAndRemovesBogusPendingRows()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.SealAsync();
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await f.FailAsync();
        await f.FailAsync();
        List<AuthenticationAuditRecord> audits = await f.AuditsAsync();
        Guid sealedId = audits[0].Id;
        List<AuthenticationAuditRecord> failures =
        [
            .. audits.Where(row =>
                row.EventCode == "Authentication.EmailLinkRejected"
            ),
        ];
        Guid orphanId = failures[0].Id;
        Guid movedId = failures[1].Id;
        long recent = f.Clock.GetUtcNow().UtcTicks;
        long ancient = (f.Clock.GetUtcNow() - TimeSpan.FromDays(30)).UtcTicks;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            // An orphan: its pending row deleted by hand.
            await db.Set<AccessPendingRecord>()
                .Where(row => row.AuditId == orphanId)
                .ExecuteDeleteAsync();
            // Poison: another chain, a sealed event, a missing event, and a
            // missing event from long ago.
            await db.Set<AccessPendingRecord>()
                .Where(row => row.AuditId == movedId)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ChainId, "Access:other")
                );
            db.AddRange(
                new AccessPendingRecord
                {
                    AuditId = sealedId,
                    ChainId = "Access:default",
                    OccurredUtcTicks = recent,
                },
                new AccessPendingRecord
                {
                    AuditId = Guid.NewGuid(),
                    ChainId = "Access:default",
                    OccurredUtcTicks = recent,
                },
                new AccessPendingRecord
                {
                    AuditId = Guid.NewGuid(),
                    ChainId = "Access:default",
                    OccurredUtcTicks = ancient,
                }
            );
            await db.SaveChangesAsync();
        }

        // Nothing else is older than OrphanAge yet.
        Assert.Equal(0, await f.Maintenance.CountOrphansAsync());
        Assert.Equal(1, await f.Maintenance.CleanupPendingAsync());

        f.Clock.Advance(TimeSpan.FromHours(2));
        var counted = new Dictionary<string, long>();
        using (var listener = new System.Diagnostics.Metrics.MeterListener())
        {
            listener.InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Auditing"
                    && instrument.Name
                        is "tasselli.audit.orphan_entries"
                            or "tasselli.audit.pending_rejected"
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            };
            listener.SetMeasurementEventCallback<long>(
                (instrument, value, _, _) =>
                {
                    lock (counted)
                    {
                        counted[instrument.Name] =
                            counted.GetValueOrDefault(instrument.Name) + value;
                    }
                }
            );
            listener.Start();
            Assert.Equal(1, await f.Maintenance.CountOrphansAsync());
            await f.Maintenance.MaintainAsync(default);
        }
        Assert.True(
            counted.GetValueOrDefault("tasselli.audit.orphan_entries") >= 1
        );
        Assert.True(
            counted.GetValueOrDefault("tasselli.audit.pending_rejected") >= 3
        );
        await using (AccessChainContext db = f.CreateDbContext())
        {
            // The moved event is now an orphan too.
            Assert.False(await db.Set<AccessPendingRecord>().AnyAsync());
        }
        Assert.Equal(2, await f.Maintenance.CountOrphansAsync());
        Assert.Equal(2, await f.Maintenance.RequeueOrphansAsync());
        Assert.Equal(0, await f.Maintenance.CountOrphansAsync());
        Assert.Equal(2, await f.SealAsync());
        Assert.True((await f.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task AFlippedMismatchSealIsStillReportedInTheDatabaseAndTheBundle()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.FailAsync();
        Guid edited = (await f.AuditsAsync())[^1].Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AuthenticationAuditRecord>()
                .Where(row => row.Id == edited)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.ActorKey, "mallory")
                );
        }
        await f.SealAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            // Hide the evidence: the seal now claims a clean entry.
            Assert.Equal(
                1,
                await db.Set<AccessSealRecord>()
                    .Where(row =>
                        row.AuditId == edited
                        && row.Status == AuditSealStatus.ContentMismatch
                    )
                    .ExecuteUpdateAsync(update =>
                        update.SetProperty(
                            row => row.Status,
                            AuditSealStatus.Sealed
                        )
                    )
            );
        }
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.Contains(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentMismatch
            && issue.EntryId == edited
        );
        Assert.Contains(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ChainBroken
            && issue.EntryId == edited
        );

        using var bundle = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            bundle,
            AuditExportRequest.For(
                AuditStream.Access,
                "default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        bundle.Position = 0;
        AuditVerificationReport offline =
            await new AuditChainVerifier([]).VerifyBundleAsync(
                bundle,
                f.Signer.PublicKeys
            );
        Assert.Contains(offline.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentMismatch
            && issue.EntryId == edited
        );
        Assert.Contains(offline.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ChainBroken
        );
    }

    [Fact]
    public async Task InspectionDetailsAreCommittedIntoTheChain()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        ).RecordAsync(
            new AuditInspection(AuditInspection.Exported, "Records:t1", 1, 9)
            {
                Format = "Csv",
                SubjectKey = AuthenticationRules.SubjectKey(f.Subject),
            },
            default
        );
        // The inspection of Records:t1 lands in the access chain of t1.
        Assert.Equal(0, await f.SealAsync());
        Assert.Equal(1, await f.SealAsync("Access:t1"));
        AuditFixture.Consistent(await f.VerifyAsync("Access:t1"));
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AuthenticationAuditInspectionRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.IncludesProtectedValues, true)
                );
        }
        Assert.Contains((await f.VerifyAsync("Access:t1")).Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
        );
    }

    [Fact]
    public async Task APerformerThatIsNoSubjectKeyIsStillRecorded()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        foreach (string performer in new[] { "operator-7", "Ada Staff" })
        {
            await recorder.RecordAsync(
                new AuditInspection(
                    AuditInspection.Verified,
                    "Access:default",
                    1,
                    0
                )
                {
                    SubjectKey = performer,
                },
                default
            );
        }
        await using AccessChainContext db = f.CreateDbContext();
        List<AuthenticationAuditInspectionRecord> details =
            await db.Set<AuthenticationAuditInspectionRecord>().ToListAsync();
        Assert.Equal(
            ["Ada Staff", "operator-7"],
            details.Select(row => row.PerformedByKey).Order()
        );
        List<AuthenticationAuditRecord> rows =
            await db.Set<AuthenticationAuditRecord>().ToListAsync();
        Assert.All(rows, row => Assert.Null(row.AccountKey));
        // The actor column takes the key when its charset allows it.
        Assert.Equal(
            ["operator-7"],
            rows.Select(row => row.ActorKey).OfType<string>()
        );
        Assert.True(
            await f.SealAsync() == 2 && (await f.VerifyAsync()).IsValid
        );
    }

    [Fact]
    public async Task StaffClientDataIsKeptUnderTheStaffMemberNotTheAccount()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        string staff = AuthenticationRules.SubjectKey(
            new("cloud", TestUserIds.Of("staff-1"))
        );
        string target = AuthenticationRules.SubjectKey(f.Subject);
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock,
            new AccessContextAccessor(),
            Microsoft.Extensions.Options.Options.Create(f.AccessOptions)
        );
        using (f.BeginRequest("198.51.100.9", "staff agent"))
        {
            await recorder.RecordAsync(
                new AuditInspection(
                    AuditInspection.Verified,
                    "Access:default",
                    1,
                    0
                )
                {
                    SubjectKey = staff,
                    OnBehalfOfKey = target,
                },
                default
            );
            await recorder.RecordAsync(
                new AuditInspection(
                    AuditInspection.Exported,
                    "Access:default",
                    1,
                    0
                )
                {
                    SubjectKey = target,
                },
                default
            );
        }
        await using AccessChainContext db = f.CreateDbContext();
        Guid own = await db.Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode == AuditInspection.Exported)
            .Select(row => row.Id)
            .SingleAsync();
        Guid acted = await db.Set<AuthenticationAuditRecord>()
            .Where(row => row.EventCode == AuditInspection.Verified)
            .Select(row => row.Id)
            .SingleAsync();
        // The staff member's client data is keyed under the staff member.
        var owners = (await f.ContextsAsync()).ToDictionary(
            row => row.AuditId,
            row => row.AccountKey
        );
        Assert.Equal(target, owners[own]);
        Assert.Equal(staff, owners[acted]);
        // The account's history never shows it.
        Assert.Empty(await f.HistoryClientsAsync(f.Subject, staff));
        // The staff member's erasure covers it; the account's row stays.
        await f.Store.EraseAccessContextAsync(
            new("cloud", TestUserIds.Of("staff-1")),
            null,
            f.Clock.GetUtcNow(),
            default
        );
        Assert.Equal(own, Assert.Single(await f.ContextsAsync()).AuditId);
        Assert.True(await f.SealAsync() > 0 && (await f.VerifyAsync()).IsValid);
    }

    [Fact]
    public async Task BackfillTakesAnUpperCutoffAndReportsTheRange()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        AuthenticationAuditRecord Old(int minutes) =>
            new()
            {
                Id = Guid.NewGuid(),
                AuthorityHash = AuthenticationRules.Hash("cloud"),
                EventCode = "Authentication.PasswordRejected",
                OccurredUtcTicks = (
                    now - TimeSpan.FromMinutes(minutes)
                ).UtcTicks,
            };
        await using (AccessChainContext db = f.CreateDbContext())
        {
            db.AddRange(Old(300), Old(240), Old(180));
            await db.SaveChangesAsync();
        }
        AccessChainBackfillResult result =
            await f.Maintenance.BackfillAccessChainAsync(
                now - TimeSpan.FromMinutes(200)
            );
        Assert.Equal(2, result.Chained);
        Assert.Equal(now - TimeSpan.FromMinutes(300), result.FromOccurred);
        Assert.Equal(now - TimeSpan.FromMinutes(240), result.ToOccurred);
        Assert.Equal(1, await f.BackfillAsync());
    }

    [Fact]
    public async Task CheckpointKeysAreTrustedOnlyInsideTheirValidity()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.SealAsync();
        AuditCheckpoint checkpoint = (
            await f.Source.LastCheckpointAsync("Access:default", default)
        )!;
        var created = new DateTimeOffset(
            checkpoint.CreatedUtcTicks,
            TimeSpan.Zero
        );
        AuditPublicKey key = f.Signer.PublicKeys[0];
        Assert.True(AuditChainVerifier.SignatureValid(checkpoint, [key]));
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                [key with { ValidUntil = created }]
            )
        );
        Assert.False(
            AuditChainVerifier.SignatureValid(
                checkpoint,
                [key with { ValidFrom = created.AddTicks(1) }]
            )
        );
    }

    [Fact]
    public async Task ChainMappingIsCheckedAtStartAndConstructorsBindWithoutAmbiguity()
    {
        await using var partial = new AccessContextFixture();
        using var signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        var services = new ServiceCollection();
        services.AddSingleton<IDbContextFactory<AccessContextContext>>(
            partial.Factory
        );
        services.AddSingleton<IAuditCheckpointSigner>(signer);
        services.AddTasselliAccessChain<AccessContextContext>();
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Contains(
            "ApplyTasselliAccessChainTables",
            Assert
                .Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<IOptions<AccessChainOptions>>()
                        .Value
                )
                .Message
        );

        // Three to six arguments bind to one constructor (no CS0121).
        Assert.NotNull(
            new EfStrongAuthenticationStore<AccessContextContext>(
                partial.Factory,
                partial.StateProtector,
                new AccessContextAccessor()
            )
        );
    }

    [Fact]
    public async Task CheckpointsAreSignedWithTheKeyValidNowOrSkipped()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        using var rotated = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys =
                [
                    new("k-old", AuditFixture.Pem())
                    {
                        ValidUntil = now - TimeSpan.FromDays(1),
                    },
                    new("k-new", AuditFixture.Pem())
                    {
                        ValidFrom = now - TimeSpan.FromHours(1),
                    },
                ],
            }
        );
        Assert.Equal("k-new", rotated.SigningKeyId(now));
        await new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            rotated,
            [],
            f.Clock
        ).SealAsync(f.Source, "Access:default", "sealer-a", default);
        AuditCheckpoint signed = (
            await f.Source.LastCheckpointAsync("Access:default", default)
        )!;
        Assert.Equal("k-new", signed.KeyId);
        Assert.True(
            (
                await new AuditChainVerifier([]).VerifySourceAsync(
                    f.Source,
                    "Access:default",
                    rotated.PublicKeys
                )
            ).IsValid
        );

        // No key valid now: the checkpoint waits and is counted.
        using var expired = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys =
                [
                    new("k-old", AuditFixture.Pem())
                    {
                        ValidUntil = now - TimeSpan.FromDays(1),
                    },
                ],
            }
        );
        await f.FailAsync();
        long skipped = 0;
        using (var listener = new System.Diagnostics.Metrics.MeterListener())
        {
            listener.InstrumentPublished = (instrument, meter) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Auditing"
                    && instrument.Name == "tasselli.audit.checkpoints_skipped"
                )
                {
                    meter.EnableMeasurementEvents(instrument);
                }
            };
            listener.SetMeasurementEventCallback<long>(
                (_, value, _, _) => Interlocked.Add(ref skipped, value)
            );
            listener.Start();
            await new AuditChainSealer(
                new AuditSealerSettings { CheckpointEvery = 1 },
                expired,
                [],
                f.Clock
            ).SealAsync(f.Source, "Access:default", "sealer-a", default);
        }
        Assert.True(skipped >= 1);
        Assert.Equal(
            signed.Id,
            (await f.Source.LastCheckpointAsync("Access:default", default))!.Id
        );

        // The sealer registration refuses such a configuration at start.
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IDbContextFactory<AccessChainContext>>(f);
        services.AddTasselliAuditSealer<AccessChainContext>(
            options =>
                options.Signing.Keys = [
                    new("k-old", AuditFixture.Pem())
                    {
                        ValidUntil = now - TimeSpan.FromDays(1),
                    },
                ],
            _ => f
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Contains(
            "valid now",
            Assert
                .Throws<OptionsValidationException>(() =>
                    provider
                        .GetRequiredService<IOptions<AuditSealerOptions>>()
                        .Value
                )
                .Message
        );
    }

    [Fact]
    public async Task ChainsNeverCheckpointedComeFirst()
    {
        await using var f = AccessChainFixture.WithContext(
            resolver: new SubjectPartitionResolver()
        );
        await f.InitializeAsync();
        string first =
            "Access:p-" + AuthenticationRules.SubjectKey(f.Subject)[..8];
        string second =
            "Access:p-"
            + AuthenticationRules.SubjectKey(
                new("cloud", TestUserIds.Of("user-2"))
            )[..8];
        await f.FailAsync();
        await f.SealAsync(first);
        f.Clock.Advance(TimeSpan.FromMinutes(1));
        await f.FailAsync();
        await f.Store.RecordLoginFailureAsync(
            "cloud",
            new("cloud", TestUserIds.Of("user-2")),
            "Authentication.EmailLinkRejected",
            f.Clock.GetUtcNow(),
            default
        );
        // Sealed without checkpoints: both chains are now past their last one.
        using var none = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys =
                [
                    new("k-x", AuditFixture.Pem())
                    {
                        ValidUntil = f.Clock.GetUtcNow() - TimeSpan.FromDays(1),
                    },
                ],
            }
        );
        var sealer = new AuditChainSealer(new(), none, [], f.Clock);
        await sealer.SealAsync(f.Source, first, "sealer-a", default);
        await sealer.SealAsync(f.Source, second, "sealer-a", default);
        Assert.Equal(
            [second, first],
            await f.Source.ListUncheckpointedChainsAsync(10, default)
        );
    }

    [Fact]
    public async Task SequenceRangesIncludeTheirStartAndExcludeTheirEnd()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            for (long sequence = 1; sequence <= 4; sequence++)
            {
                var id = Guid.NewGuid();
                db.AddRange(
                    new AuthenticationAuditRecord
                    {
                        Id = id,
                        AuthorityHash = "authority",
                        EventCode = "Authentication.EmailLinkRejected",
                        OccurredUtcTicks = sequence * 10,
                    },
                    new AuthenticationAuditChainRecord
                    {
                        AuditId = id,
                        ChainId = "Access:default",
                        OccurredUtcTicks = sequence * 10,
                        ContentHash = new string('0', 64),
                    },
                    new AccessSealRecord
                    {
                        AuditId = id,
                        ChainId = "Access:default",
                        Sequence = sequence,
                        PreviousHash = new string('0', 64),
                        ContentHash = new string('0', 64),
                        ChainHash = new string('0', 64),
                        Status = AuditSealStatus.Sealed,
                        SealedUtcTicks = sequence * 10,
                    }
                );
            }
            await db.SaveChangesAsync();
        }
        Assert.Equal<(long, long)?>(
            (2, 3),
            await f.Source.FindSequenceRangeAsync(
                "Access:default",
                20,
                40,
                default
            )
        );
        Assert.Null(
            await f.Source.FindSequenceRangeAsync(
                "Access:default",
                41,
                long.MaxValue,
                default
            )
        );
    }

    [Fact]
    public async Task ACheckpointAtATakenSequenceIsRefusedAndAnyOtherConflictThrows()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        AuditCheckpoint first = Checkpoint(1);
        Assert.True(await f.Source.AddCheckpointAsync(first, default));
        Assert.False(await f.Source.AddCheckpointAsync(Checkpoint(1), default));
        await Assert.ThrowsAsync<DbUpdateException>(() =>
            f.Source.AddCheckpointAsync(first with { Sequence = 2 }, default)
        );
    }

    [Fact]
    public async Task ACheckpointReceiptIsCheckedAndWrittenOnceOnItsOwnRow()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        AuditCheckpoint first = Checkpoint(1);
        Assert.True(await f.Source.AddCheckpointAsync(first, default));
        Assert.True(await f.Source.AddCheckpointAsync(Checkpoint(2), default));
        foreach (string invalid in new[] { new string('r', 16385), "r\0r" })
        {
            AuditException error = await Assert.ThrowsAsync<AuditException>(
                () =>
                    f.Source.SetCheckpointReceiptAsync(
                        first.Id,
                        invalid,
                        default
                    )
            );
            Assert.Equal(AuditErrorCodes.InvalidValue, error.Code);
        }
        string receipt = new('r', 16384);
        await f.Source.SetCheckpointReceiptAsync(first.Id, receipt, default);
        await f.Source.SetCheckpointReceiptAsync(first.Id, "later", default);
        List<string?> receipts = [];
        await foreach (
            AuditCheckpoint checkpoint in f.Source.ReadCheckpointsAsync(
                "Access:default",
                default
            )
        )
        {
            receipts.Add(checkpoint.ExternalReceipt);
        }
        Assert.Equal([receipt, null], receipts);
    }

    [Fact]
    public async Task ACommitWithoutSealsOrUnderAnotherOwnerLeavesTheHead()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        AuditChainHead lease = (
            await f.Source.TryLeaseAsync(
                "Access:default",
                "sealer-a",
                now,
                now + TimeSpan.TicksPerMinute,
                default
            )
        )!;
        Assert.True(await f.Source.CommitAsync(lease, "sealer-a", [], default));
        AuditSeal seal = new(
            Guid.NewGuid(),
            "Access:default",
            1,
            lease.ChainHash,
            new string('0', 64),
            new string('0', 64),
            AuditSealStatus.Sealed,
            now
        );
        Assert.False(
            await f.Source.CommitAsync(lease, "sealer-b", [seal], default)
        );
        Assert.Equal(
            lease,
            await f.Source.ReadHeadAsync("Access:default", default)
        );
    }

    [Fact]
    public async Task APendingEventThatNoLongerEncodesRecomputesToZeros()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.FailAsync();
        Guid id = Assert.Single(await f.AuditsAsync()).Id;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AuthenticationAuditChainRecord>()
                .Where(row => row.AuditId == id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.Commitment, "not hex")
                );
        }
        AuditChainCandidate candidate = Assert.Single(
            await f.Source.ReadPendingAsync("Access:default", 10, default)
        );
        Assert.Equal(new string('0', 64), candidate.RecomputedContentHash);
    }

    [Fact]
    public async Task SealsAndCheckpointsAreReadPastAFullPage()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            for (long sequence = 1; sequence <= 501; sequence++)
            {
                var id = Guid.NewGuid();
                // No chain row: every item is read as the bare seal.
                db.AddRange(
                    new AuthenticationAuditRecord
                    {
                        Id = id,
                        AuthorityHash = "authority",
                        EventCode = "Authentication.EmailLinkRejected",
                        OccurredUtcTicks = sequence,
                    },
                    new AccessSealRecord
                    {
                        AuditId = id,
                        ChainId = "Access:default",
                        Sequence = sequence,
                        PreviousHash = new string('0', 64),
                        ContentHash = new string('0', 64),
                        ChainHash = new string('0', 64),
                        Status = AuditSealStatus.Sealed,
                        SealedUtcTicks = sequence,
                    },
                    new AccessCheckpointRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = "Access:default",
                        Sequence = sequence,
                        ChainHash = new string('0', 64),
                        KeyId = "k1",
                        Algorithm = "ES256",
                        Signature = "signature",
                    }
                );
            }
            await db.SaveChangesAsync();
        }
        List<AuditChainItem> items = [];
        await foreach (
            AuditChainItem item in f.Source.ReadSealedAsync(
                "Access:default",
                1,
                501,
                default
            )
        )
        {
            items.Add(item);
        }
        List<long> checkpoints = [];
        await foreach (
            AuditCheckpoint checkpoint in f.Source.ReadCheckpointsAsync(
                "Access:default",
                default
            )
        )
        {
            checkpoints.Add(checkpoint.Sequence);
        }
        IEnumerable<long> expected = Enumerable
            .Range(1, 501)
            .Select(i => (long)i);
        Assert.Equal(expected, items.Select(item => item.Seal.Sequence));
        Assert.All(items, item => Assert.Null(item.StoredContentHash));
        Assert.Equal(expected, checkpoints);
    }

    [Fact]
    public async Task InspectionsAreRecordedAsChainedEvents()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        string key = AuthenticationRules.SubjectKey(f.Subject);
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        await recorder.RecordAsync(
            new AuditInspection(AuditInspection.Exported, "Records:t1", 1, 9)
            {
                Format = "Csv",
                IncludesProtectedValues = true,
                SubjectKey = key,
            },
            default
        );
        await recorder.RecordAsync(
            new AuditInspection(
                AuditInspection.Verified,
                "Access:default",
                1,
                0
            )
            {
                SubjectKey = "not-a-subject-key",
            },
            default
        );
        await using AccessChainContext db = f.CreateDbContext();
        AuthenticationAuditRecord exported =
            await db.Set<AuthenticationAuditRecord>()
                .SingleAsync(row => row.EventCode == AuditInspection.Exported);
        Assert.Equal(key, exported.AccountKey);
        Assert.Equal(
            AuthenticationRules.Hash(
                EfStrongAuthenticationStore<AccessChainContext>.InspectionAuthority
            ),
            exported.AuthorityHash
        );
        AuthenticationAuditInspectionRecord details =
            await db.Set<AuthenticationAuditInspectionRecord>()
                .SingleAsync(row => row.AuditId == exported.Id);
        Assert.Equal(
            ("Records:t1", 1L, 9L, "Csv", true),
            (
                details.ChainId,
                details.FromSequence,
                details.ToSequence,
                details.Format,
                details.IncludesProtectedValues
            )
        );
        AuthenticationAuditRecord verified =
            await db.Set<AuthenticationAuditRecord>()
                .SingleAsync(row => row.EventCode == AuditInspection.Verified);
        Assert.Null(verified.AccountKey);
        Assert.Equal(
            2,
            await db.Set<AuthenticationAuditChainRecord>()
                .CountAsync(row =>
                    row.AuditId == exported.Id || row.AuditId == verified.Id
                )
        );
        await Assert.ThrowsAsync<ArgumentException>(async () =>
            await recorder.RecordAsync(
                new AuditInspection("Audit.Deleted", "Access:default", 1, 1),
                default
            )
        );
    }

    [Fact]
    public async Task TheExporterRecordsItsInspectionBeforeStreaming()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.SealAsync();
        var exporter = new AuditExporter(
            [f.Source],
            [
                new EfAuditInspectionRecorder<AccessChainContext>(
                    f,
                    f.StateProtector,
                    f.Clock
                ),
            ],
            f.Clock,
            f.Signer
        );
        using var output = new MemoryStream();
        await exporter.ExportAsync(
            output,
            AuditExportRequest.For(
                AuditStream.Access,
                "default",
                AuditExportFormat.Csv
            ),
            default
        );
        string[] lines = Encoding
            .UTF8.GetString(output.ToArray())
            .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.StartsWith("sequence,status,event_id", lines[0]);
        Assert.Contains(lines, line => line.Contains("SessionCreated"));
        Assert.Equal(1, await f.CountAsync(AuditInspection.Exported));
        await Assert.ThrowsAsync<AuditException>(() =>
            exporter.ExportAsync(
                Stream.Null,
                AuditExportRequest.For(
                    AuditStream.Access,
                    "default",
                    AuditExportFormat.JsonLines
                ) with
                {
                    IncludeProtectedValues = true,
                },
                default
            )
        );
    }

    [Fact]
    public async Task AnAccessCsvOfOneSequenceHoldsItsRow()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        Assert.True(await f.SealAsync() >= 1);
        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            AuditExportRequest.For(
                AuditStream.Access,
                "default",
                AuditExportFormat.Csv
            ) with
            {
                FromSequence = 1,
                ToSequence = 1,
            },
            default
        );
        string[] lines = Encoding
            .UTF8.GetString(output.ToArray())
            .Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("1,", lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public async Task AddTasselliAccessChainPlugsIntoTheSealerAndNeedsIt()
    {
        // Records and identity in two contexts, as most hosts keep them.
        await using var records = new AuditFixture();
        await records.InitializeAsync();
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        string pem = AuditFixture.Pem();
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IDbContextFactory<AccessChainContext>>(f);
        services.AddSingleton<IDbContextFactory<AuditTestContext>>(records);
        services.AddSingleton(f.StateProtector);
        services.AddTasselliAuditSealer<AuditTestContext>(
            options => options.Signing.Keys = [new("k1", pem)],
            _ => records
        );
        services.AddTasselliAccessChain<AccessChainContext>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );
        Assert.Contains(provider.GetServices<AuditSealingTarget>(), target =>
            target.Source is EfAccessChainSource<AccessChainContext>
        );
        Assert.Contains(provider.GetServices<IAuditChainSource>(), source =>
            source.Stream == AuditStream.Access
        );
        Assert.Contains(
            provider.GetServices<IAuditInspectionRecorder>(),
            recorder =>
                recorder is EfAuditInspectionRecorder<AccessChainContext>
        );
        AuditSealer sealer = provider.GetRequiredService<AuditSealer>();
        Assert.Contains(provider.GetServices<IAuditMaintenance>(), item =>
            item is AccessChainMaintenance<AccessChainContext>
        );
        Assert.True(await sealer.SealPendingAsync() > 0);
        Assert.Equal(0, await f.PendingCountAsync());
        Assert.Equal(
            0,
            (
                await provider
                    .GetRequiredService<
                        AccessChainMaintenance<AccessChainContext>
                    >()
                    .BackfillAccessChainAsync()
            ).Chained
        );

        var missing = new ServiceCollection();
        missing.AddSingleton<IDbContextFactory<AccessChainContext>>(f);
        missing.AddTasselliAccessChain<AccessChainContext>();
        await using ServiceProvider bare = missing.BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                bare.GetRequiredService<IOptions<AccessChainOptions>>().Value
            );
        Assert.Contains("AddTasselliAuditSealer", error.Message);
    }

    [Fact]
    public void AccessContentHashIsStable()
    {
        var content = new AccessAuditContent(
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001"),
            "Access:default",
            638_000_000_000_000_000,
            new string('a', 64),
            new string('b', 64),
            "Authentication.SessionCreated",
            null,
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000002"),
            new string('c', 64)
        );
        string hash = content.ComputeHash();
        Assert.Equal(
            hash,
            new AccessAuditContentHasher().Compute(content.ToJson(hash))
        );
        Assert.NotEqual(
            hash,
            (content with { Commitment = null }).ComputeHash()
        );
        Assert.NotEqual(
            hash,
            (content with { SessionId = null }).ComputeHash()
        );
        Assert.Throws<AuditException>(() =>
            (content with { Commitment = "not hex" }).ComputeHash()
        );
        Assert.Equal(GoldenAccessHash, hash);
    }

    [Fact]
    public void ChainOptionsAcceptTheirBoundsAndRefuseTheNextValue()
    {
        var tick = TimeSpan.FromTicks(1);
        foreach (
            (Action<AccessChainOptions> configure, bool expected) in new (
                Action<AccessChainOptions>,
                bool
            )[]
            {
                (
                    options => options.BackfillMargin = TimeSpan.FromMinutes(1),
                    true
                ),
                (
                    options =>
                        options.BackfillMargin = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (options => options.BackfillBatchSize = 1, true),
                (options => options.BackfillBatchSize = 0, false),
                (options => options.BackfillBatchSize = 5000, true),
                (options => options.BackfillBatchSize = 5001, false),
                (options => options.OrphanAge = TimeSpan.FromMinutes(1), true),
                (
                    options =>
                        options.OrphanAge = TimeSpan.FromMinutes(1) - tick,
                    false
                ),
                (
                    options => options.OrphanWindow = options.OrphanAge + tick,
                    true
                ),
                (options => options.OrphanWindow = options.OrphanAge, false),
            }
        )
        {
            var options = new AccessChainOptions();
            configure(options);
            Assert.Equal(expected, options.IsValid());
        }
    }

    [Fact]
    public async Task BackfillExcludesItsCutoffAndReadsPastFullPages()
    {
        await using var f = AccessChainFixture.WithContext(chain: options =>
            options.BackfillBatchSize = 1
        );
        await f.InitializeAsync();
        long cutoff = (
            f.Clock.GetUtcNow() - f.ChainOptions.BackfillMargin
        ).UtcTicks;
        // Two rows at the same time fill two pages of one row each.
        AuthenticationAuditRecord[] legacy =
        [
            LegacyAudit(cutoff - 1),
            LegacyAudit(cutoff - 1),
            LegacyAudit(cutoff),
        ];
        await using (AccessChainContext db = f.CreateDbContext())
        {
            db.AddRange(legacy);
            await db.SaveChangesAsync();
        }

        AccessChainBackfillResult result =
            await f.Maintenance.BackfillAccessChainAsync();
        Assert.Equal(2, result.Chained);
        var chained = new DateTimeOffset(cutoff - 1, TimeSpan.Zero);
        Assert.Equal(chained, result.FromOccurred);
        Assert.Equal(chained, result.ToOccurred);
        await using (AccessChainContext db = f.CreateDbContext())
        {
            Assert.False(
                await db.Set<AuthenticationAuditChainRecord>()
                    .AnyAsync(row => row.AuditId == legacy[2].Id)
            );
        }

        // A run that chains nothing records no run.
        Assert.Equal(0, await f.BackfillAsync());
        Assert.Equal(
            1,
            await f.CountAsync(
                EfStrongAuthenticationStore<AccessChainContext>.AccessChainBackfilled
            )
        );
    }

    [Fact]
    public async Task ABackfillRowThatCannotBeChainedIsLeftToTheNextRun()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        long ticks = (f.Clock.GetUtcNow() - TimeSpan.FromHours(2)).UtcTicks;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            db.AddRange(LegacyAudit(ticks), LegacyAudit(ticks));
            await db.SaveChangesAsync();
        }
        // The batched save and the single save of the first page are lost.
        var maintenance = new AccessChainMaintenance<AccessChainContext>(
            new LosingFactory(f.Path, 2),
            f.StateProtector,
            Microsoft.Extensions.Options.Options.Create(
                new AccessChainOptions { BackfillBatchSize = 1 }
            ),
            f.Clock
        );

        Assert.Equal(1, (await maintenance.BackfillAccessChainAsync()).Chained);
        Assert.Equal(1, await f.BackfillAsync());
    }

    [Fact]
    public async Task InspectionsKeepDatabaseZeroAndBoundTheirKeys()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        var recorder = new EfAuditInspectionRecorder<AccessChainContext>(
            f,
            f.StateProtector,
            f.Clock
        );
        string longest = new('o', 128);
        await recorder.RecordAsync(
            new AuditInspection(AuditInspection.Exported, "Records:t1", 1, 9)
            {
                Database = 0,
                SubjectKey = longest,
            },
            default
        );
        await recorder.RecordAsync(
            new AuditInspection(
                AuditInspection.Verified,
                "Access:default",
                1,
                0
            )
            {
                SubjectKey = longest + "o",
            },
            default
        );
        await recorder.RecordAsync(
            new AuditInspection(AuditInspection.Viewed, "Access:default", 1, 0)
            {
                SubjectKey = "",
                OnBehalfOfKey = "",
            },
            default
        );
        await using (AccessChainContext db = f.CreateDbContext())
        {
            var rows = await db.Set<AuthenticationAuditRecord>()
                .Join(
                    db.Set<AuthenticationAuditInspectionRecord>(),
                    audit => audit.Id,
                    inspection => inspection.AuditId,
                    (audit, inspection) =>
                        new
                        {
                            audit.EventCode,
                            audit.ActorKey,
                            inspection.ChainId,
                            inspection.PerformedByKey,
                            inspection.OnBehalfOfKey,
                        }
                )
                .ToDictionaryAsync(row => row.EventCode);
            Assert.Equal(
                "Records:t1@0",
                rows[AuditInspection.Exported].ChainId
            );
            Assert.Equal(
                longest,
                rows[AuditInspection.Exported].PerformedByKey
            );
            Assert.Equal(longest, rows[AuditInspection.Exported].ActorKey);
            Assert.Null(rows[AuditInspection.Verified].PerformedByKey);
            Assert.Null(rows[AuditInspection.Verified].ActorKey);
            Assert.Null(rows[AuditInspection.Viewed].PerformedByKey);
            Assert.Null(rows[AuditInspection.Viewed].OnBehalfOfKey);
        }

        // Only a canonical index is split off the stored chain.
        foreach (
            (string stored, string chainId, short? database) in new (
                string,
                string,
                short?
            )[]
            {
                ("Records:t1@0", "Records:t1", 0),
                ("Records:t1@10", "Records:t1", 10),
                ("Records:t1@03", "Records:t1@03", null),
            }
        )
        {
            AccessInspectionDetails details =
                EfStrongAuthenticationStore<AccessChainContext>.InspectionDetails(
                    new AuthenticationAuditInspectionRecord
                    {
                        AuditId = Guid.NewGuid(),
                        ChainId = stored,
                        FromSequence = 1,
                        ToSequence = 9,
                    }
                );
            Assert.Equal(
                (chainId, database),
                (details.ChainId, details.Database)
            );
        }
    }

    [Fact]
    public async Task UncheckpointedChainsSkipGenesisAndHeadsSignedAtTheirSequence()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            // a: sealed, never signed; b: signed at its head; c: at genesis;
            // d: signed below its head.
            foreach (
                (string chainId, long sequence) in new[]
                {
                    ("Access:a", 1L),
                    ("Access:b", 5L),
                    ("Access:c", 0L),
                    ("Access:d", 5L),
                }
            )
            {
                db.Add(
                    new AccessChainHeadRecord
                    {
                        ChainId = chainId,
                        Sequence = sequence,
                        ChainHash = AuditHashes.Genesis(chainId),
                    }
                );
            }
            foreach (
                (string chainId, long sequence) in new[]
                {
                    ("Access:b", 5L),
                    ("Access:d", 4L),
                }
            )
            {
                db.Add(
                    new AccessCheckpointRecord
                    {
                        Id = Guid.NewGuid(),
                        ChainId = chainId,
                        Sequence = sequence,
                        ChainHash = new string('0', 64),
                        KeyId = "k1",
                        Algorithm = "ES256",
                        Signature = "signature",
                    }
                );
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(
            ["Access:a", "Access:d"],
            await f.Source.ListUncheckpointedChainsAsync(10, default)
        );
    }

    [Fact]
    public async Task ALeaseEndingNowIsFreeForAnotherSealer()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        long until = now + TimeSpan.TicksPerMinute;
        Assert.NotNull(
            await f.Source.TryLeaseAsync(
                "Access:default",
                "sealer-a",
                now,
                until,
                default
            )
        );
        Assert.Null(
            await f.Source.TryLeaseAsync(
                "Access:default",
                "sealer-b",
                until - 1,
                until + TimeSpan.TicksPerMinute,
                default
            )
        );
        Assert.NotNull(
            await f.Source.TryLeaseAsync(
                "Access:default",
                "sealer-b",
                until,
                until + TimeSpan.TicksPerMinute,
                default
            )
        );
        Assert.Equal("sealer-b", await LeaseOwnerAsync(f));
    }

    [Fact]
    public async Task AHeadInsertThatFailsIsTriedOnceMoreAndLeasedAtTheNextCall()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        var source = new EfAccessChainSource<AccessChainContext>(
            new LosingFactory(f.Path, 1)
        );
        long now = f.Clock.GetUtcNow().UtcTicks;
        long until = now + TimeSpan.TicksPerMinute;

        Assert.Null(
            await source.TryLeaseAsync(
                "Access:default",
                "sealer-a",
                now,
                until,
                default
            )
        );
        Assert.Null(await LeaseOwnerAsync(f));
        Assert.NotNull(
            await source.TryLeaseAsync(
                "Access:default",
                "sealer-a",
                now,
                until,
                default
            )
        );
    }

    [Fact]
    public async Task ARequeueThatLosesTheRaceOnAPartialPageLeavesItToTheNextPass()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.FailAsync();
        await f.FailAsync();
        await f.FailAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AccessPendingRecord>().ExecuteDeleteAsync();
        }
        f.Clock.Advance(TimeSpan.FromHours(2));
        var maintenance = new AccessChainMaintenance<AccessChainContext>(
            new LosingFactory(f.Path, 1),
            f.StateProtector,
            Microsoft.Extensions.Options.Options.Create(f.ChainOptions),
            f.Clock
        );

        Assert.Equal(0, await maintenance.RequeueOrphansAsync());
        Assert.Equal(3, await maintenance.RequeueOrphansAsync());
    }

    [Fact]
    public async Task RequeueReadsOrphansPastAFullPage()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        long ticks = (f.Clock.GetUtcNow() - TimeSpan.FromHours(2)).UtcTicks;
        await using (AccessChainContext db = f.CreateDbContext())
        {
            for (int index = 0; index < 501; index++)
            {
                AuthenticationAuditRecord audit = LegacyAudit(ticks - index);
                db.AddRange(audit, ChainOf(audit));
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(501, await f.Maintenance.RequeueOrphansAsync());
        Assert.Equal(501, await f.PendingCountAsync());
    }

    [Fact]
    public async Task PendingAccessRowsWithoutAnEventTakeNoPlaceOfAPass()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            db.Add(
                new AccessPendingRecord
                {
                    AuditId = Guid.NewGuid(),
                    ChainId = "Access:gone",
                }
            );
            await db.SaveChangesAsync();
        }

        Assert.Equal(
            ["Access:default"],
            await f.Source.ListPendingChainsAsync(1, default)
        );
        Assert.True(await f.SealAsync() > 0);
        Assert.Empty(await f.Source.ListPendingChainsAsync(1, default));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnAccessHeadIsNotCreatedAgainForAChainWithSealsOrCheckpoints(
        bool retired
    )
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        await f.LoginAsync();
        await f.SealAsync();
        Assert.NotNull(
            await f.SignHeadAsync()
                ?? await f.Source.LastCheckpointAsync("Access:default", default)
        );
        await f.FailAsync();
        await using (AccessChainContext db = f.CreateDbContext())
        {
            await db.Set<AccessChainHeadRecord>().ExecuteDeleteAsync();
            _ = retired
                ? await db.Set<AccessSealRecord>().ExecuteDeleteAsync()
                : await db.Set<AccessCheckpointRecord>().ExecuteDeleteAsync();
        }

        InvalidOperationException error =
            await Assert.ThrowsAnyAsync<InvalidOperationException>(() =>
                f.SealAsync()
            );

        Assert.Contains(
            "Access:default",
            error.Message,
            StringComparison.Ordinal
        );
        await using AccessChainContext left = f.CreateDbContext();
        Assert.False(await left.Set<AccessChainHeadRecord>().AnyAsync());
    }

    // Orphans are counted in [now - OrphanWindow, now - OrphanAge); pending
    // rows without an event go whatever their date, but for OrphanAge around
    // now.
    [Fact]
    public async Task OrphansAreCountedInTheirWindowAndRejectedPendingRowsAreRemovedAtAnyDate()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        long now = f.Clock.GetUtcNow().UtcTicks;
        long from = now - f.ChainOptions.OrphanWindow.Ticks;
        long to = now - f.ChainOptions.OrphanAge.Ticks;
        long ahead = now + f.ChainOptions.OrphanAge.Ticks;
        long[] recorded = [from - 1, from, to - 1, to, ahead, ahead + 1];
        await using (AccessChainContext db = f.CreateDbContext())
        {
            foreach (long ticks in recorded)
            {
                // A chained event with no pending row, and a pending row
                // that matches no event.
                AuthenticationAuditRecord audit = LegacyAudit(ticks);
                db.AddRange(
                    audit,
                    ChainOf(audit),
                    new AccessPendingRecord
                    {
                        AuditId = Guid.NewGuid(),
                        ChainId = "Access:default",
                        OccurredUtcTicks = ticks,
                    }
                );
            }
            await db.SaveChangesAsync();
        }

        Assert.Equal(2, await f.Maintenance.CountOrphansAsync());
        Assert.Equal(4, await f.Maintenance.CleanupPendingAsync());
        await using AccessChainContext left = f.CreateDbContext();
        Assert.Equal(
            [to, ahead],
            await left.Set<AccessPendingRecord>()
                .Select(row => row.OccurredUtcTicks)
                .OrderBy(ticks => ticks)
                .ToListAsync()
        );
    }

    [Fact]
    public async Task AMaintenancePassWithNothingToDoCountsNothing()
    {
        await using var f = AccessChainFixture.WithContext();
        await f.InitializeAsync();
        var counted = new ConcurrentQueue<long>();
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (
                instrument.Meter.Name == "Tasselli.Auditing"
                && instrument.Name
                    is "tasselli.audit.orphan_entries"
                        or "tasselli.audit.pending_rejected"
            )
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => counted.Enqueue(value)
        );
        listener.Start();

        await f.Maintenance.MaintainAsync(default);
        Assert.DoesNotContain(0L, counted);
    }

    private static AuditCheckpoint Checkpoint(long sequence) =>
        new(
            Guid.NewGuid(),
            "Access:default",
            sequence,
            new string('0', 64),
            0,
            "k1",
            "ES256",
            "signature"
        );

    private static async Task ChainedSealedExportedAndVerified(bool postgres)
    {
        await using var f = AccessChainFixture.WithContext(postgres);
        await f.InitializeAsync();
        using (f.BeginRequest("198.51.100.7", "agent"))
        {
            await f.LoginAsync();
        }
        await f.FailAsync();
        List<AuthenticationAuditRecord> audits = await f.AuditsAsync();
        Assert.True(audits.Count >= 2);
        await using (DbContext db = f.CreateDbContext())
        {
            foreach (AuthenticationAuditRecord audit in audits)
            {
                AuthenticationAuditChainRecord chain =
                    await db.Set<AuthenticationAuditChainRecord>()
                        .SingleAsync(row => row.AuditId == audit.Id);
                Assert.Equal("Access:default", chain.ChainId);
                Assert.Equal(audit.OccurredUtcTicks, chain.OccurredUtcTicks);
                Assert.Equal(
                    EfAccessChainSource<AccessChainContext>.Recompute(
                        audit,
                        chain
                    ),
                    chain.ContentHash
                );
                Assert.True(
                    await db.Set<AccessPendingRecord>()
                        .AnyAsync(row => row.AuditId == audit.Id)
                );
            }
        }
        Assert.Equal(audits.Count, await f.SealAsync());
        Assert.Equal(0, await f.PendingCountAsync());
        AuditVerificationReport report = await f.VerifyAsync();
        Assert.True(report.IsValid);
        Assert.Equal(audits.Count, report.EntriesChecked);
        Assert.True(report.CheckpointsVerified >= 1);

        var exporter = new AuditExporter([f.Source], [], f.Clock, f.Signer);
        using var bundle = new MemoryStream();
        AuditExportResult result = await exporter.ExportAsync(
            bundle,
            AuditExportRequest.For(
                AuditStream.Access,
                "default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        Assert.Equal(audits.Count, result.Entries);
        bundle.Position = 0;
        AuditVerificationReport offline =
            await new AuditChainVerifier([]).VerifyBundleAsync(
                bundle,
                f.Signer.PublicKeys
            );
        Assert.True(offline.IsValid);
        Assert.Equal(audits.Count, offline.EntriesChecked);
        string text = Encoding.UTF8.GetString(bundle.ToArray());
        Assert.DoesNotContain("198.51.100.7", text);
    }

    private static AuthenticationAuditRecord LegacyAudit(long ticks) =>
        new()
        {
            Id = Guid.NewGuid(),
            AuthorityHash = AuthenticationRules.Hash("cloud"),
            EventCode = "Authentication.PasswordRejected",
            OccurredUtcTicks = ticks,
        };

    private static AuthenticationAuditChainRecord ChainOf(
        AuthenticationAuditRecord audit
    ) =>
        new()
        {
            AuditId = audit.Id,
            ChainId = "Access:default",
            OccurredUtcTicks = audit.OccurredUtcTicks,
            ContentHash = new string('0', 64),
        };

    private static async Task<string?> LeaseOwnerAsync(
        AccessChainFixture<AccessChainContext> f
    )
    {
        await using AccessChainContext db = f.CreateDbContext();
        return await db.Set<AccessChainHeadRecord>()
            .Where(head => head.ChainId == "Access:default")
            .Select(head => head.LeaseOwner)
            .SingleAsync();
    }

    // Its first saves throw as a lost race would.
    private sealed class LosingFactory(string path, int losses)
        : IDbContextFactory<AccessChainContext>
    {
        private readonly DbContextOptions<AccessChainContext> _options =
            new DbContextOptionsBuilder<AccessChainContext>()
                .UseSqlite(
                    "Data Source=" + path + ";Pooling=False;Default Timeout=30"
                )
                .AddInterceptors(new LostRace(losses))
                .Options;

        public AccessChainContext CreateDbContext() => new(_options);
    }

    private sealed class LostRace(int losses) : SaveChangesInterceptor
    {
        private int _saves;

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Interlocked.Increment(ref _saves) <= losses
                ? throw new DbUpdateException("A concurrent writer won.")
                : base.SavingChangesAsync(eventData, result, cancellationToken);
    }
}

public sealed class TasselliSessionAuditActorTests
{
    private static readonly AuthenticationSubject Target = new(
        "cloud",
        TestUserIds.Of("user-1")
    );
    private static readonly AuthenticationSubject Staff = new(
        "cloud",
        TestUserIds.Of("staff-1")
    );

    [Fact]
    public async Task ANormalSessionActsForItsOwnSubject()
    {
        SessionState session = Session() with { ContextId = "team-1" };
        AuditActor actor = (await SourceFor(session).GetCurrentAsync(default))!;
        Assert.Equal(AuthenticationRules.SubjectKey(Target), actor.SubjectKey);
        Assert.Equal(AuditActorKind.User, actor.Kind);
        Assert.Null(actor.OnBehalfOfKey);
        Assert.Equal(session.Id, actor.SessionId);
        Assert.Equal("team-1", actor.ContextKey);
    }

    [Fact]
    public async Task AnImpersonationSessionNamesTheStaffAndTheTarget()
    {
        var staffSession = Guid.NewGuid();
        SessionState session = Session() with
        {
            Actor = new SessionActor(Staff, staffSession),
        };
        AuditActor actor = (await SourceFor(session).GetCurrentAsync(default))!;
        Assert.Equal(AuthenticationRules.SubjectKey(Staff), actor.SubjectKey);
        Assert.Equal(
            AuthenticationRules.SubjectKey(Target),
            actor.OnBehalfOfKey
        );
        Assert.Equal(session.Id, actor.SessionId);
    }

    [Fact]
    public async Task NoSessionMeansNoActor()
    {
        var accessor = new HttpContextAccessor
        {
            HttpContext = new DefaultHttpContext(),
        };
        Assert.Null(
            await new TasselliSessionAuditActorSource(accessor).GetCurrentAsync(
                default
            )
        );
        Assert.Null(
            await new TasselliSessionAuditActorSource(
                new HttpContextAccessor()
            ).GetCurrentAsync(default)
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheSessionActorWinsInEitherRegistrationOrder(bool trailFirst)
    {
        var services = new ServiceCollection();
        if (trailFirst)
        {
            services.AddTasselliAuditTrail<AuditTestContext>();
            services.AddTasselliAuditSessionActor();
        }
        else
        {
            services.AddTasselliAuditSessionActor();
            services.AddTasselliAuditTrail<AuditTestContext>();
        }
        using ServiceProvider provider = services.BuildServiceProvider();
        Assert.IsType<TasselliSessionAuditActorSource>(
            provider.GetRequiredService<IAuditActorSource>()
        );
        Assert.Single(services, item =>
            item.ServiceType == typeof(IAuditActorSource)
        );
    }

    private static TasselliSessionAuditActorSource SourceFor(
        SessionState session
    )
    {
        var http = new DefaultHttpContext();
        http.Features.Set(
            new SessionHttpIdentityFeature(
                new SessionIdentity(session, []),
                new SessionClient(SessionProfile.Browser, "browser", "binding")
            )
        );
        return new(new HttpContextAccessor { HttpContext = http });
    }

    private static SessionState Session()
    {
        DateTimeOffset now = DateTimeOffset.UnixEpoch.AddYears(56);
        return new(
            Guid.NewGuid(),
            "test-product",
            SessionProfile.Browser,
            "browser",
            "binding-hash",
            new SessionAuthentication(
                Target,
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                now,
                0,
                0
            ),
            now,
            now.AddDays(30),
            now.AddDays(7),
            null
        );
    }
}
