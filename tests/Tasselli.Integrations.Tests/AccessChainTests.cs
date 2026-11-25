using System.Text;
using Microsoft.AspNetCore.DataProtection;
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
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

public sealed class AccessChainTests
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
            // missing event older than the orphan window.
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

        // Nothing is older than OrphanAge yet.
        Assert.Equal(0, await f.Maintenance.CountOrphansAsync());
        Assert.Equal(0, await f.Maintenance.CleanupPendingAsync());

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
            List<AccessPendingRecord> left = await db.Set<AccessPendingRecord>()
                .ToListAsync();
            // Only the row older than the window is left; the moved event
            // is now an orphan too.
            Assert.Equal(ancient, Assert.Single(left).OccurredUtcTicks);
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

    internal sealed class SubjectPartitionResolver : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                request.SubjectKey is { } key ? "p-" + key[..8] : "default"
            );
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

internal abstract class AccessChainContextBase(
    DbContextOptions options,
    bool accessContext
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccountConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationCredentialConfiguration()
        );
        modelBuilder.ApplyConfiguration(
            new AuthenticationChallengeConfiguration()
        );
        modelBuilder.ApplyConfiguration(new AuthenticationAuditConfiguration());
        modelBuilder.ApplyConfiguration(new InteractiveSessionConfiguration());
        modelBuilder.ApplyConfiguration(
            new InteractiveSessionTokenConfiguration()
        );
        if (accessContext)
        {
            modelBuilder.ApplyConfiguration(
                new AuthenticationAccessContextConfiguration()
            );
        }
        modelBuilder.ApplyTasselliAccessChainTables();
        modelBuilder.ApplyConfiguration(
            new AuthenticationAuditInspectionConfiguration()
        );
    }
}

internal sealed class AccessChainContext(
    DbContextOptions<AccessChainContext> options
) : AccessChainContextBase(options, true);

internal sealed class AccessChainOnlyContext(
    DbContextOptions<AccessChainOnlyContext> options
) : AccessChainContextBase(options, false);

// Fails the commit of a login after every INSERT of its transaction ran.
internal sealed class AccessChainFailure : DbTransactionInterceptor
{
    public bool Enabled { get; set; }

    public bool Fired { get; private set; }

    public override ValueTask<InterceptionResult> TransactionCommittingAsync(
        System.Data.Common.DbTransaction transaction,
        TransactionEventData eventData,
        InterceptionResult result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            Enabled
            && eventData
                .Context!.ChangeTracker.Entries<AuthenticationAuditRecord>()
                .Any(entry =>
                    entry.Entity.EventCode == "Authentication.SessionCreated"
                )
            && eventData
                .Context.ChangeTracker.Entries<AuthenticationAuditChainRecord>()
                .Any()
        )
        {
            Fired = true;
            throw new InvalidOperationException("Injected commit failure.");
        }
        return ValueTask.FromResult(result);
    }
}

// Chains Target through its own context just before the backfill's first
// batched save, so that save hits a duplicate key.
internal sealed class BackfillRace : SaveChangesInterceptor
{
    public AuthenticationAuditRecord? Target { get; set; }

    public IDbContextFactory<AccessChainContext>? Factory { get; set; }

    public bool Fired { get; private set; }

    public override async ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    )
    {
        if (
            !Fired
            && Target is { } target
            && Factory is { } factory
            && eventData
                .Context!.ChangeTracker.Entries<AuthenticationAuditChainRecord>()
                .Count() > 1
        )
        {
            Fired = true;
            await using AccessChainContext other =
                await factory.CreateDbContextAsync(cancellationToken);
            other.AddRange(
                new AuthenticationAuditChainRecord
                {
                    AuditId = target.Id,
                    ChainId = "Access:other",
                    OccurredUtcTicks = target.OccurredUtcTicks,
                    ContentHash = new string('0', 64),
                },
                new AccessPendingRecord
                {
                    AuditId = target.Id,
                    ChainId = "Access:other",
                    OccurredUtcTicks = target.OccurredUtcTicks,
                }
            );
            await other.SaveChangesAsync(cancellationToken);
        }
        return result;
    }
}

internal static class AccessChainFixture
{
    public static AccessChainFixture<AccessChainContext> WithContext(
        bool postgres = false,
        Action<AccessChainOptions>? chain = null,
        IAuditPartitionResolver? resolver = null
    ) => new(options => new(options), postgres, true, chain, resolver);

    public static AccessChainFixture<AccessChainOnlyContext> WithoutContext(
        bool postgres = false
    ) => new(options => new(options), postgres, false, null, null);
}

internal sealed class AccessChainFixture<TContext>
    : IDbContextFactory<TContext>,
        IAsyncDisposable
    where TContext : DbContext
{
    private readonly bool _postgres;
    private readonly Func<DbContextOptions<TContext>, TContext> _create;
    private readonly DbContextOptions<TContext> _options;
    private SessionClient? _client;

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "tasselli-chain-" + Guid.NewGuid().ToString("N") + ".db"
        );
    public AuthenticationSubject Subject { get; } =
        new("cloud", TestUserIds.Of("user-1"));
    public StrongAuthenticationTests.TestClock Clock { get; } = new();
    public AccessChainFailure Failure { get; } = new();
    public BackfillRace Race { get; } = new();
    public AccessContextOptions AccessOptions { get; }
    public AccessChainOptions ChainOptions { get; }
    public IAuthenticationStateProtector StateProtector { get; } =
        new DataProtectionAuthenticationStateProtector(
            new EphemeralDataProtectionProvider()
        );
    public EfStrongAuthenticationStore<TContext> Store { get; }
    public AccessChainMaintenance<TContext> Maintenance { get; }
    public StrongAuthenticationTests.TestAuthority Authority { get; }
    public StrongAuthenticationService Primary { get; }
    public InteractiveSessionService Sessions { get; }
    public PemAuditCheckpointSigner Signer { get; }
    public EfAccessChainSource<TContext> Source { get; }

    public AccessChainFixture(
        Func<DbContextOptions<TContext>, TContext> create,
        bool postgres,
        bool accessContext,
        Action<AccessChainOptions>? chain,
        IAuditPartitionResolver? resolver
    )
    {
        _postgres = postgres;
        _create = create;
        var options = new DbContextOptionsBuilder<TContext>();
        if (postgres)
        {
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(
                Environment.GetEnvironmentVariable("TASSELLI_TEST_POSTGRES")
                    ?? throw new InvalidOperationException(
                        "A disposable PostgreSQL test server is required."
                    )
            )
            {
                Database = "tasselli_chain_" + Guid.NewGuid().ToString("N"),
                IncludeErrorDetail = false,
            };
            options.UseNpgsql(builder.ConnectionString, provider =>
                provider.EnableRetryOnFailure()
            );
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options.AddInterceptors(Failure, Race).Options;
        AccessOptions = new()
        {
            CaptureIpAddress = true,
            CaptureUserAgent = true,
        };
        ChainOptions = new();
        chain?.Invoke(ChainOptions);
        Store = new(
            this,
            StateProtector,
            accessContext ? new AccessContextAccessor() : null,
            Microsoft.Extensions.Options.Options.Create(AccessOptions),
            [],
            Clock,
            resolver,
            Microsoft.Extensions.Options.Options.Create(ChainOptions)
        );
        Maintenance = new(
            this,
            StateProtector,
            Microsoft.Extensions.Options.Options.Create(ChainOptions),
            Clock,
            accessContext ? new AccessContextAccessor() : null,
            Microsoft.Extensions.Options.Options.Create(AccessOptions),
            resolver
        );
        Authority = new(
            new(
                Subject,
                "binding",
                Clock.GetUtcNow(),
                AuthenticationAssurance.Primary,
                0
            )
        );
        Authority.Policy = Authority.Policy with
        {
            Methods =
                Authority.Policy.Methods | StrongAuthenticationMethods.Primary,
            RequiredAssurance = AuthenticationAssurance.Primary,
        };
        Primary = new(
            Store,
            Authority,
            Microsoft.Extensions.Options.Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Primary,
                }
            ),
            Clock
        );
        Sessions = new(
            Store,
            new SessionPrincipalSource(Subject),
            Microsoft.Extensions.Options.Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = "test-product",
                }
            ),
            Clock
        );
        Signer = new PemAuditCheckpointSigner(
            new AuditCheckpointSigningOptions
            {
                Keys = [new("k1", AuditFixture.Pem())],
            }
        );
        Source = new(this);
    }

    public TContext CreateDbContext() => _create(_options);

    public async Task InitializeAsync()
    {
        await using TContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public IDisposable BeginRequest(string? ip, string? agent) =>
        AccessContextAccessor.Begin(AccessOptions, Clock, ip, agent);

    public async Task<SessionGrant> LoginAsync()
    {
        _client = new SessionClient(
            SessionProfile.Browser,
            "browser",
            AuthenticationRules.Token()
        );
        Authority.Actor = Authority.Actor with
        {
            SessionBinding = _client.Binding,
        };
        AuthenticationTicket proof = await Primary.CompletePrimaryLoginAsync();
        return await Sessions.LoginWithInformationAsync(
            Subject,
            proof.Token,
            InteractiveSessionService.NewRequestId(),
            _client,
            null
        );
    }

    public Task<SessionGrant> RefreshAsync(SessionGrant grant)
    {
        Clock.Advance(TimeSpan.FromMinutes(1));
        return Sessions.RefreshAsync(
            grant.RefreshToken,
            InteractiveSessionService.NewRequestId(),
            new(grant.Session.Profile, grant.Session.ClientId, grant.Binding)
        );
    }

    public Task FailAsync() =>
        Store.RecordLoginFailureAsync(
            Subject.Authority,
            Subject,
            "Authentication.EmailLinkRejected",
            Clock.GetUtcNow(),
            default
        );

    public async Task<int> BackfillAsync() =>
        (await Maintenance.BackfillAccessChainAsync()).Chained;

    public Task<long> SealAsync(string chainId = "Access:default") =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 2 },
            Signer,
            [],
            Clock
        ).SealAsync(Source, chainId, "sealer-a", CancellationToken.None);

    /// <summary>Signs a checkpoint at the head now; null when refused.</summary>
    public Task<AuditCheckpoint?> SignHeadAsync(
        string chainId = "Access:default"
    ) =>
        new AuditChainSealer(
            new AuditSealerSettings { CheckpointEvery = 1 },
            Signer,
            [],
            Clock
        ).CheckpointAsync(Source, chainId, CancellationToken.None);

    public Task<AuditVerificationReport> VerifyAsync(
        string chainId = "Access:default"
    ) =>
        new AuditChainVerifier([]).VerifySourceAsync(
            Source,
            chainId,
            Signer.PublicKeys
        );

    public async Task<List<AuthenticationAuditRecord>> AuditsAsync()
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .OrderBy(row => row.OccurredUtcTicks)
            .ThenBy(row => row.Id)
            .ToListAsync();
    }

    public async Task<AuthenticationAuditChainRecord> ChainAsync(Guid auditId)
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditChainRecord>()
            .AsNoTracking()
            .SingleAsync(row => row.AuditId == auditId);
    }

    public async Task<List<AuthenticationAccessContextRecord>> ContextsAsync()
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAccessContextRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task<List<SessionLoginInformation>> HistoryClientsAsync(
        AuthenticationSubject subject,
        string actorKey
    ) =>
        [
            .. (
                await Store.ListAsync(
                    subject,
                    new(
                        (CursorRequest)
                            PaginationParser
                                .Parse(
                                    new PaginationInput(Limit: 100),
                                    new PaginationPolicy(
                                        PaginationMode.Cursor,
                                        PaginationModes.Cursor,
                                        10,
                                        100
                                    )
                                )
                                .Value
                    ),
                    default
                )
            )
                .Items.Where(item => item.ActorKey == actorKey)
                .Select(item => item.Client)
                .OfType<SessionLoginInformation>(),
        ];

    public async Task<int> PendingCountAsync()
    {
        await using TContext context = CreateDbContext();
        return await context.Set<AccessPendingRecord>().CountAsync();
    }

    public async Task<int> CountAsync(string code)
    {
        await using TContext context = CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .CountAsync(row => row.EventCode == code);
    }

    public async ValueTask DisposeAsync()
    {
        if (_postgres)
        {
            await using TContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        Signer.Dispose();
        if (!_postgres && File.Exists(Path))
        {
            File.Delete(Path);
        }
    }
}
