using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Verification in the background (RFC 0032). Every storage scenario runs on
// SQLite and on the test server.
public sealed class AuditVerificationTests
{
    private const string Chain = VerificationFixture.Chain;
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(60);
    private static readonly JsonSerializerOptions Web = new(
        JsonSerializerDefaults.Web
    );

    [Fact]
    public async Task TheIssueLimitCutsTheListAndCountsEveryIssue()
    {
        var verifier = new AuditChainVerifier([]);
        AuditCheckpoint[] unsigned = BadCheckpoints(Chain, 1001);
        AuditVerificationReport full = await VerifyEmptyAsync(null);
        AuditVerificationReport cut = await VerifyEmptyAsync(1000);

        Assert.Equal(1001, full.Issues.Length);
        Assert.Null(full.IssueCounts);
        Assert.DoesNotContain(
            "issueCounts",
            JsonSerializer.Serialize(full, Web),
            StringComparison.Ordinal
        );
        Assert.Equal(1000, cut.Issues.Length);
        Assert.Equal(full.Issues.Take(1000), cut.Issues);
        Assert.False(cut.IsValid);
        Assert.Equal(
            full.Issues.GroupBy(issue => issue.Kind)
                .ToDictionary(group => group.Key, group => group.LongCount()),
            cut.IssueCounts!.ToDictionary()
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            VerifyEmptyAsync(0)
        );
        Assert.Contains(
            "\"CheckpointSignatureInvalid\":1001",
            JsonSerializer.Serialize(cut, Web),
            StringComparison.Ordinal
        );

        Task<AuditVerificationReport> VerifyEmptyAsync(int? keep) =>
            verifier.VerifyAsync(
                Chain,
                AsyncEnumerable.Empty<AuditChainItem>(),
                unsigned,
                [],
                new AuditVerificationOptions { MaximumIssues = keep }
            );
    }

    [Fact]
    public async Task TheIssueLimitOfABundleCountsWhatTheWholeReportHolds()
    {
        await using var f = new AuditFixture(checkpointEvery: 3);
        await f.InitializeAsync();
        await f.AddBatchesAsync("a", "b", "c", "d", "e", "f");
        await f.SealAsync();
        using var output = new MemoryStream();
        await new AuditExporter([f.Source], [], f.Clock, f.Signer).ExportAsync(
            output,
            new AuditExportRequest(
                "Records:default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        // The tail is cut while the manifest still declares 6, and a trusted
        // checkpoint does not verify: an issue of the walk and one after it.
        byte[] bundle = Encoding.UTF8.GetBytes(
            AuditFixture.CutBundle(
                Encoding.UTF8.GetString(output.ToArray()),
                3,
                6
            )
        );

        AuditVerificationReport full = await VerifyAsync(null);
        AuditVerificationReport cut = await VerifyAsync(1);

        Assert.True(full.Issues.Length > 1);
        Assert.Equal(full.Issues[0], Assert.Single(cut.Issues));
        Assert.False(cut.IsValid);
        Assert.Equal(
            full.Issues.GroupBy(issue => issue.Kind)
                .ToDictionary(group => group.Key, group => group.LongCount()),
            cut.IssueCounts!.ToDictionary()
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            VerifyAsync(0)
        );

        async Task<AuditVerificationReport> VerifyAsync(int? keep)
        {
            using var stream = new MemoryStream(bundle);
            return await new AuditChainVerifier([]).VerifyBundleAsync(
                stream,
                f.Signer.PublicKeys,
                [.. BadCheckpoints("Records:default", 1)],
                new AuditVerificationOptions { MaximumIssues = keep }
            );
        }
    }

    [Fact]
    public Task TheWorkerStoresTheReportOfTheSynchronousCheck() =>
        SameReport(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheWorkerStoresTheReportOfTheSynchronousCheck() =>
        SameReport(true);

    [Fact]
    public Task StartsAtTheSameMomentGiveOneRow() => SameMoment(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresStartsAtTheSameMomentGiveOneRow() => SameMoment(true);

    [Fact]
    public Task OnlyTheOwnerReachesARow() => Ownership(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOnlyTheOwnerReachesARow() => Ownership(true);

    [Fact]
    public Task AStartKeepsTheTenNewestFinishedRows() => Pruned(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAStartKeepsTheTenNewestFinishedRows() => Pruned(true);

    [Fact]
    public Task OneOfTwoWorkersClaimsARow() => TwoWorkers(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresOneOfTwoWorkersClaimsARow() => TwoWorkers(true);

    [Fact]
    public Task ThePartitionsTakeTurns() => Turns(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresThePartitionsTakeTurns() => Turns(true);

    [Fact]
    public Task APartitionAnotherWorkerWorksForComesLast() => Busy(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPartitionAnotherWorkerWorksForComesLast() =>
        Busy(true);

    [Fact]
    public Task ARowOfADeadWorkerIsClaimedAgain() => DeadWorker(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARowOfADeadWorkerIsClaimedAgain() => DeadWorker(true);

    [Fact]
    public Task AnAttemptThatThrowsIsRepeatedThreeTimes() => Throws(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnAttemptThatThrowsIsRepeatedThreeTimes() =>
        Throws(true);

    [Fact]
    public Task AnAttemptThatTakesTooLongFailsAtOnce() => TooLong(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnAttemptThatTakesTooLongFailsAtOnce() => TooLong(true);

    [Fact]
    public Task AHostStopGivesTheRowBack() => HostStop(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAHostStopGivesTheRowBack() => HostStop(true);

    [Fact]
    public Task ADeleteStopsTheWorkerAtTheNextRenewal() => Deleted(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresADeleteStopsTheWorkerAtTheNextRenewal() =>
        Deleted(true);

    [Fact]
    public Task ARenewalKeepsTheLeaseAndTheRow() => Renewed(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARenewalKeepsTheLeaseAndTheRow() => Renewed(true);

    [Fact]
    public Task ALateWorkerWritesNothing() => LateWorker(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresALateWorkerWritesNothing() => LateWorker(true);

    [Fact]
    public Task AnExpiredRowIsGoneBeforeTheCleanup() => Expired(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnExpiredRowIsGoneBeforeTheCleanup() => Expired(true);

    [Fact]
    public Task AChainThatGrowsDuringTheWalkIsReported() => Grows(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAChainThatGrowsDuringTheWalkIsReported() => Grows(true);

    [Fact]
    public Task ARetirementDuringTheWalkDropsTheReport() => Retired(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARetirementDuringTheWalkDropsTheReport() =>
        Retired(true);

    [Fact]
    public Task AFailedAuditEventLeavesNoReport() => NoEvent(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAFailedAuditEventLeavesNoReport() => NoEvent(true);

    [Fact]
    public Task TheStoredReportHoldsAThousandIssues() => ManyIssues(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTheStoredReportHoldsAThousandIssues() =>
        ManyIssues(true);

    [Fact]
    public Task ErasureDeletesTheRowsOfTheSubject() => Erasure(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresErasureDeletesTheRowsOfTheSubject() => Erasure(true);

    [Fact]
    public async Task AProcessThatDoesNotExecuteLeavesTheRowWaiting()
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(false);
        Guid id = await f.StartAsync();
        using var worker = new AuditVerificationWorker<VerificationContext>(
            f.Database,
            f.Services.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Options.Options.Create(
                new AuditVerificationWorkerOptions { Execute = false }
            ),
            f.Database.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditVerificationWorker<VerificationContext>>
                .Instance
        )
        {
            PollEvery = TimeSpan.FromMilliseconds(1),
        };
        await worker.StartAsync(default);
        // Returns at once instead of polling.
        await worker.ExecuteTask!.WaitAsync(Guard);
        Assert.Equal(
            AuditVerificationState.Waiting,
            (await f.FindAsync(id))!.State
        );
    }

    [Fact]
    public async Task TheHostedWorkerRunsWhatWaits()
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(false);
        Guid id = await f.StartAsync();
        using AuditVerificationWorker<VerificationContext> worker = new(
            f.Database,
            f.Services.GetRequiredService<IServiceScopeFactory>(),
            Microsoft.Extensions.Options.Options.Create(
                new AuditVerificationWorkerOptions()
            ),
            f.Database.Clock,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<AuditVerificationWorker<VerificationContext>>
                .Instance
        )
        {
            PollEvery = TimeSpan.FromMilliseconds(10),
        };
        await worker.StartAsync(default);
        using var limit = new CancellationTokenSource(Guard);
        while (
            (await f.FindAsync(id))!.State is not AuditVerificationState.Done
        )
        {
            await Task.Delay(20, limit.Token);
        }
        await worker.StopAsync(default);
    }

    [Theory]
    [InlineData("export")]
    [InlineData("recorder")]
    [InlineData("table")]
    public async Task TheHostDoesNotStartWithoutWhatItNeeds(string missing)
    {
        await using var chain = new AccessChainFixture<VerificationContext>(
            options => new(options),
            false,
            true,
            null,
            null
        );
        await using var plain = AccessChainFixture.WithContext();
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        builder.Services.AddSingleton(chain.StateProtector);
        builder.Services.AddSingleton<IDbContextFactory<VerificationContext>>(
            chain
        );
        builder.Services.AddSingleton<IDbContextFactory<AccessChainContext>>(
            plain
        );
        if (missing != "export")
        {
            builder.Services.AddTasselliAuditExport();
        }
        if (missing != "recorder")
        {
            builder.Services.AddTasselliAuditInspectionRecorder<VerificationContext>();
        }
        if (missing == "table")
        {
            builder.Services.AddTasselliAuditVerifications<AccessChainContext>();
        }
        else
        {
            builder.Services.AddTasselliAuditVerifications<VerificationContext>();
        }
        using IHost host = builder.Build();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            );
        Assert.Contains(
            "AddTasselliAuditVerifications",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task NothingIsAddedToAHostThatDoesNotRegisterIt()
    {
        await using var chain = AccessChainFixture.WithContext();
        await using AccessChainContext context = chain.CreateDbContext();
        Assert.Null(
            context.Model.FindEntityType(typeof(AuditVerificationRecord))
        );
        var services = new ServiceCollection();
        services.AddTasselliAuditExport();
        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType == typeof(IAuditVerifications)
            || descriptor.ServiceType == typeof(ISubjectErasureParticipant)
        );
    }

    private static async Task SameReport(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        AuditVerificationKeys keys =
            f.Services.GetRequiredService<AuditVerificationKeys>();
        AuditVerificationReport expected =
            await AuditVerificationRun.VerifyAsync(
                new AuditChainVerifier([]),
                f.Source,
                Chain,
                keys,
                null,
                new AuditVerificationOptions { MaximumIssues = 1000 },
                default
            );
        var owner = new AuditVerificationOwner("staff", "ada");
        AuditVerificationStart started = await f.Verifications.StartAsync(
            new(Chain, owner)
            {
                TrustedCheckpoints =
                [
                    BadCheckpoints("Access:other", 1)[0] with
                    {
                        ExternalReceipt = "receipt-of-the-caller",
                    },
                ],
            },
            default
        );
        Guid id = started.Status!.Id;
        Assert.Equal(AuditVerificationState.Waiting, started.Status.State);
        AuditVerificationRecord waiting = Assert.Single(await f.RowsAsync());
        Assert.DoesNotContain(
            "receipt-of-the-caller",
            waiting.Input!,
            StringComparison.Ordinal
        );

        Assert.True(await f.RunAsync());
        Assert.False(await f.RunAsync());

        AuditVerificationStatus done = (await f.FindAsync(id, owner))!;
        Assert.Equal(AuditVerificationState.Done, done.State);
        Assert.Null(done.Error);
        Assert.Equal(
            JsonSerializer.Serialize(expected, Web),
            JsonSerializer.Serialize(done.Report, Web)
        );
        AuditVerificationRecord row = Assert.Single(await f.RowsAsync());
        Assert.Null(row.Input);
        Assert.Null(row.LeaseToken);
        Assert.Equal(id.ToString("N"), row.ActiveKey);
        Assert.Equal(1, await f.EventsAsync());
    }

    private static async Task SameMoment(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        Guid[] ids = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => Task.Run(() => f.StartAsync()))
        );
        Assert.Single(ids.Distinct());
        Assert.Single(await f.RowsAsync());

        var other = new AuditVerificationOwner("bo", null);
        AuditVerificationStart[] starts = await Task.WhenAll(
            Enumerable
                .Range(1, 8)
                .Select(to =>
                    Task.Run(() =>
                        f.Verifications.StartAsync(
                            new(Chain, other) { ToSequence = to },
                            default
                        )
                    )
                )
        );
        AuditVerificationStart accepted = Assert.Single(starts, start =>
            start.Status is not null
        );
        Assert.All(starts.Where(start => start.Status is null), start =>
            Assert.Equal(accepted.Status!.Id, start.ActiveId)
        );
        Assert.Equal(2, (await f.RowsAsync()).Count);
    }

    private static async Task Ownership(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        Guid id = await f.StartAsync();
        // No body and the default body are one request.
        Assert.Equal(
            id,
            (
                await f.Verifications.StartAsync(
                    new(Chain, VerificationFixture.Ada) { FromSequence = 1 },
                    default
                )
            )
                .Status!
                .Id
        );
        AuditVerificationStart busy = await f.Verifications.StartAsync(
            new("Access:other", VerificationFixture.Ada),
            default
        );
        Assert.Null(busy.Status);
        Assert.Equal(id, busy.ActiveId);

        // Another person, the same person under impersonation, and a key that
        // differs in case only.
        foreach (
            AuditVerificationOwner stranger in new AuditVerificationOwner[]
            {
                new("bo", null),
                new("ada", "bo"),
                new("ADA", null),
            }
        )
        {
            Assert.Null(await f.FindAsync(id, stranger));
            Assert.False(
                await f.Verifications.DeleteAsync(id, Chain, stranger, default)
            );
        }
        Assert.Null(
            await f.Verifications.FindAsync(
                id,
                "Access:other",
                VerificationFixture.Ada,
                default
            )
        );
        Assert.Null(await f.FindAsync(Guid.NewGuid()));
        Assert.NotEqual(id, await f.StartAsync(new("ADA", null)));
        Assert.True(
            await f.Verifications.DeleteAsync(
                id,
                Chain,
                VerificationFixture.Ada,
                default
            )
        );
        Assert.Null(await f.FindAsync(id));
    }

    private static async Task Pruned(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var ids = new List<Guid>();
        for (int index = 0; index < 12; index++)
        {
            ids.Add(await f.StartAsync());
            f.Database.Clock.Advance(TimeSpan.FromSeconds(1));
            Assert.True(await f.RunAsync());
        }
        Guid last = await f.StartAsync();
        Assert.Equal(
            ids.Skip(2).Append(last).Order(),
            (await f.RowsAsync()).Select(row => row.Id).Order()
        );
    }

    private static async Task TwoWorkers(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var gate = Gate.In(f);
        await f.StartAsync();
        Task<bool>[] runs =
        [
            Task.Run(f.RunAsync),
            Task.Run(f.RunAsync),
            Task.Run(f.RunAsync),
        ];
        await gate.ReachedAsync();
        // The gate holds the one that claimed; the others end without a row.
        Task<bool> first = await Task.WhenAny(runs).WaitAsync(Guard);
        Task<bool> second = await Task.WhenAny(runs.Where(run => run != first))
            .WaitAsync(Guard);
        Assert.False(await first);
        Assert.False(await second);
        gate.Open();
        bool[] ran = await Task.WhenAll(runs).WaitAsync(Guard);
        Assert.Single(ran, value => value);
        Assert.Equal(1, await f.EventsAsync());
    }

    private static async Task Turns(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        await WaitAsync(f, "a", "a", "a", "b");
        using AuditVerificationWorker<VerificationContext> worker = f.Worker();
        var served = new List<string>();
        for (int run = 0; run < 4; run++)
        {
            HashSet<Guid> before = await DoneAsync();
            Assert.True(await worker.RunOnceAsync(default));
            HashSet<Guid> after = await DoneAsync();
            served.Add(
                (await f.RowsAsync())
                    .Single(row =>
                        after.Contains(row.Id) && !before.Contains(row.Id)
                    )
                    .PersonKey
            );
        }
        Assert.Equal(["p0", "p3", "p1", "p2"], served);

        // The last one served waits behind one that has had its turn before.
        await WaitAsync(f, "a", "b");
        Assert.True(await worker.RunOnceAsync(default));
        Assert.Equal(
            "Access:a",
            (await f.RowsAsync())
                .Single(row => row.State == AuditVerificationState.Waiting)
                .ChainId
        );

        async Task<HashSet<Guid>> DoneAsync() =>
            [
                .. (await f.RowsAsync())
                    .Where(row => row.State == AuditVerificationState.Done)
                    .Select(row => row.Id),
            ];
    }

    private static async Task Busy(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        List<Guid> ids = await WaitAsync(f, "a", "a", "b");
        await AbandonAsync(f, ids[0], attempts: 1);
        Assert.True(await f.RunAsync());
        Assert.Equal(
            ids[1],
            (await f.RowsAsync())
                .Single(row => row.State == AuditVerificationState.Waiting)
                .Id
        );
    }

    // One verification for each partition named, each of another person.
    private static async Task<List<Guid>> WaitAsync(
        VerificationFixture f,
        params string[] partitions
    )
    {
        var ids = new List<Guid>();
        foreach (string partition in partitions)
        {
            AuditVerificationStart start = await f.Verifications.StartAsync(
                new("Access:" + partition, new("p" + ids.Count, null)),
                default
            );
            ids.Add(start.Status!.Id);
            f.Database.Clock.Advance(TimeSpan.FromSeconds(1));
        }
        return ids;
    }

    private static async Task DeadWorker(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        Guid id = await f.StartAsync();
        await AbandonAsync(f, id, attempts: 2);
        Assert.False(await f.RunAsync());
        f.Database.Clock.Advance(TimeSpan.FromMinutes(3));
        Assert.True(await f.RunAsync());
        Assert.Equal(
            AuditVerificationState.Done,
            (await f.FindAsync(id))!.State
        );

        Guid third = await f.StartAsync();
        await AbandonAsync(f, third, attempts: 3);
        f.Database.Clock.Advance(TimeSpan.FromMinutes(3));
        Assert.False(await f.RunAsync());
        AuditVerificationStatus failed = (await f.FindAsync(third))!;
        Assert.Equal(AuditVerificationState.Failed, failed.State);
        Assert.Equal(AuditErrorCodes.VerificationFailed, failed.Error);
        // The key is free again.
        Assert.NotEqual(third, await f.StartAsync());
    }

    // As a process that died with the lease would leave the row.
    private static Task AbandonAsync(
        VerificationFixture f,
        Guid id,
        int attempts
    )
    {
        long until = (
            f.Database.Clock.GetUtcNow() + TimeSpan.FromMinutes(2)
        ).UtcTicks;
        return f.ChangeAsync(rows =>
            rows.Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(
                            row => row.State,
                            AuditVerificationState.Running
                        )
                        .SetProperty(row => row.LeaseToken, Guid.NewGuid())
                        .SetProperty(row => row.LeaseExpiresUtcTicks, until)
                        .SetProperty(row => row.Attempts, attempts)
                )
        );
    }

    private static async Task Throws(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        f.Source.DuringWalk = _ => throw new TimeoutException("Injected.");
        Guid id = await f.StartAsync();
        for (int attempt = 1; attempt <= 3; attempt++)
        {
            Assert.True(await f.RunAsync());
            Assert.False(await f.RunAsync());
            AuditVerificationRecord row = Assert.Single(await f.RowsAsync());
            Assert.True(row.ExpiresUtcTicks > row.DueUtcTicks);
            f.Database.Clock.Advance(TimeSpan.FromMinutes(1));
        }
        AuditVerificationStatus failed = (await f.FindAsync(id))!;
        Assert.Equal(AuditVerificationState.Failed, failed.State);
        Assert.Equal(AuditErrorCodes.VerificationFailed, failed.Error);
        Assert.Null(failed.Report);
        Assert.Null(Assert.Single(await f.RowsAsync()).Input);
        Assert.Equal(0, await f.EventsAsync());
    }

    private static async Task TooLong(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        f.Source.DuringWalk = token =>
            Task.Delay(Timeout.InfiniteTimeSpan, token);
        Guid id = await f.StartAsync();
        using AuditVerificationWorker<VerificationContext> worker = f.Worker(
            maximumDuration: TimeSpan.FromSeconds(1)
        );
        Assert.True(await worker.RunOnceAsync(default).WaitAsync(Guard));
        AuditVerificationStatus failed = (await f.FindAsync(id))!;
        Assert.Equal(AuditVerificationState.Failed, failed.State);
        Assert.Equal(AuditErrorCodes.VerificationTimedOut, failed.Error);
        Assert.Equal(0, await f.EventsAsync());
    }

    private static async Task HostStop(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var gate = Gate.In(f);
        Guid id = await f.StartAsync();
        using var stopping = new CancellationTokenSource();
        using AuditVerificationWorker<VerificationContext> worker = f.Worker();
        Task<bool> run = worker.RunOnceAsync(stopping.Token);
        await gate.ReachedAsync();
        await stopping.CancelAsync();
        Assert.True(await run.WaitAsync(Guard));

        AuditVerificationRecord row = Assert.Single(await f.RowsAsync());
        Assert.Equal(AuditVerificationState.Waiting, row.State);
        Assert.Equal(0, row.Attempts);
        Assert.Null(row.LeaseToken);
        gate.Open();
        Assert.True(await f.RunAsync());
        Assert.Equal(
            AuditVerificationState.Done,
            (await f.FindAsync(id))!.State
        );
    }

    private static async Task Deleted(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var gate = Gate.In(f);
        Guid id = await f.StartAsync();
        Task<bool> run = f.RunAsync();
        await gate.ReachedAsync();
        Assert.True(
            await f.Verifications.DeleteAsync(
                id,
                Chain,
                VerificationFixture.Ada,
                default
            )
        );
        // The gate stays closed: only the lost row can end the walk.
        Assert.True(await run.WaitAsync(Guard));
        Assert.Empty(await f.RowsAsync());
        Assert.Equal(0, await f.EventsAsync());
    }

    private static async Task Renewed(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var gate = Gate.In(f);
        Guid id = await f.StartAsync();
        using AuditVerificationWorker<VerificationContext> worker = f.Worker(
            retention: TimeSpan.FromMinutes(3)
        );
        Task<bool> run = worker.RunOnceAsync(default);
        await gate.ReachedAsync();
        using var limit = new CancellationTokenSource(Guard);
        // Longer than the lease and than the retention.
        for (int step = 0; step < 4; step++)
        {
            f.Database.Clock.Advance(TimeSpan.FromSeconds(90));
            long now = f.Database.Clock.GetUtcNow().UtcTicks;
            while (
                Assert.Single(await f.RowsAsync()).LeaseExpiresUtcTicks
                != now + TimeSpan.FromMinutes(2).Ticks
            )
            {
                await Task.Delay(10, limit.Token);
            }
            Assert.False(await f.RunAsync());
        }
        gate.Open();
        Assert.True(await run.WaitAsync(Guard));
        AuditVerificationRecord row = Assert.Single(await f.RowsAsync());
        Assert.Equal(id, row.Id);
        Assert.Equal(AuditVerificationState.Done, row.State);
        Assert.Equal(1, row.Attempts);
    }

    private static async Task LateWorker(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var gate = Gate.In(f);
        Guid id = await f.StartAsync();
        // No renewal during the walk: the one before the event finds out.
        using AuditVerificationWorker<VerificationContext> worker = f.Worker(
            renewEvery: TimeSpan.FromHours(1)
        );
        Task<bool> run = worker.RunOnceAsync(default);
        await gate.ReachedAsync();
        var taken = Guid.NewGuid();
        await f.ChangeAsync(rows =>
            rows.Where(row => row.Id == id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.LeaseToken, taken)
                )
        );
        gate.Open();
        Assert.True(await run.WaitAsync(Guard));

        AuditVerificationRecord row = Assert.Single(await f.RowsAsync());
        Assert.Equal(AuditVerificationState.Running, row.State);
        Assert.Equal(taken, row.LeaseToken);
        Assert.Null(row.Report);
        Assert.NotNull(row.Input);
        Assert.Equal(0, await f.EventsAsync());
    }

    private static async Task Expired(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        Guid id = await f.StartAsync();
        f.Database.Clock.Advance(TimeSpan.FromHours(25));
        Assert.Null(await f.FindAsync(id));
        Assert.False(
            await f.Verifications.DeleteAsync(
                id,
                Chain,
                VerificationFixture.Ada,
                default
            )
        );
        Guid next = await f.StartAsync(to: 2);
        Assert.Equal(next, Assert.Single(await f.RowsAsync()).Id);

        f.Database.Clock.Advance(TimeSpan.FromHours(25));
        Assert.False(await f.RunAsync());
        Assert.Empty(await f.RowsAsync());
        Assert.Equal(0, await f.EventsAsync());
    }

    private static async Task Grows(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        // After the checkpoints are read and before the first entry.
        f.Source.BeforeWalk = async () =>
        {
            f.Source.BeforeWalk = null;
            await f.AddEntriesAsync(2);
        };
        Guid id = await f.StartAsync();
        Assert.True(await f.RunAsync());
        AuditVerificationStatus done = (await f.FindAsync(id))!;
        Assert.Equal(AuditVerificationState.Done, done.State);
        Assert.Equal(6, done.Report!.LastSequence);
        Assert.Equal(
            AuditVerificationIssueKind.Unauthenticated,
            Assert.Single(done.Report.Issues).Kind
        );
    }

    private static async Task Retired(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var retired = new AuditRetirement(
            Guid.NewGuid(),
            Chain,
            2,
            new string('0', 64),
            Guid.NewGuid(),
            1,
            2,
            Guid.NewGuid(),
            2,
            "k1",
            "ES256",
            "signature"
        );
        // The walk and the last read see it: that report is invalid and
        // must neither be kept nor counted.
        f.Source.Origin = read => read > 1 ? retired : null;
        Guid id = await f.StartAsync();
        using var failures = new FailureCounter();
        Assert.True(await f.RunAsync());
        Assert.Equal(0, failures.Count);
        AuditVerificationStatus waiting = (await f.FindAsync(id))!;
        Assert.Equal(AuditVerificationState.Waiting, waiting.State);
        Assert.Null(waiting.Report);
        Assert.Equal(0, await f.EventsAsync());

        f.Source.Origin = null;
        Assert.True(await f.RunAsync());
        Assert.Equal(
            AuditVerificationState.Done,
            (await f.FindAsync(id))!.State
        );
        Assert.Equal(0, failures.Count);

        // The same retirement, whose receipt arrives during the walk: every
        // third read is the last one of an attempt.
        f.Source.Origin = read =>
            retired with
            {
                ExternalReceipt = read % 3 == 0 ? "receipt" : null,
            };
        Guid next = await f.StartAsync(to: 3);
        Assert.True(await f.RunAsync());
        Assert.Equal(
            AuditVerificationState.Done,
            (await f.FindAsync(next))!.State
        );
    }

    private static async Task NoEvent(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        f.Source.MoreCheckpoints = BadCheckpoints(Chain, 1);
        f.Recorder.Broken = true;
        Guid id = await f.StartAsync();
        using var failures = new FailureCounter();
        Assert.True(await f.RunAsync());
        AuditVerificationStatus waiting = (await f.FindAsync(id))!;
        Assert.Equal(AuditVerificationState.Waiting, waiting.State);
        Assert.Null(waiting.Report);
        Assert.Equal(0, failures.Count);
        Assert.Equal(0, await f.EventsAsync());

        f.Recorder.Broken = false;
        f.Database.Clock.Advance(TimeSpan.FromMinutes(1));
        Assert.True(await f.RunAsync());
        Assert.False((await f.FindAsync(id))!.Report!.IsValid);
        Assert.Equal(1, failures.Count);
        Assert.Equal(1, await f.EventsAsync());
    }

    private static async Task ManyIssues(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        f.Source.MoreCheckpoints = BadCheckpoints(Chain, 1001);
        Guid id = await f.StartAsync();
        Assert.True(await f.RunAsync());
        AuditVerificationReport report = (await f.FindAsync(id))!.Report!;
        Assert.False(report.IsValid);
        Assert.Equal(1000, report.Issues.Length);
        Assert.Equal(
            1001,
            report.IssueCounts![
                AuditVerificationIssueKind.CheckpointSignatureInvalid
            ]
        );
    }

    private static async Task Erasure(bool postgres)
    {
        await using VerificationFixture f =
            await VerificationFixture.CreateAsync(postgres);
        var subject = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("erased")
        );
        string key = InboxRealtimeGroups.SubjectKey(subject);
        await f.StartAsync(new(key, null));
        await f.StartAsync(new("staff", key));
        await f.StartAsync(new("old-staff-key", null));
        Guid kept = await f.StartAsync(new(key.ToUpperInvariant(), null));
        ISubjectErasureParticipant participant = f
            .Services.GetServices<ISubjectErasureParticipant>()
            .Single();
        var context = new SubjectErasureContext(
            new(subject, "performer") { ActorKeys = ["old-staff-key"] },
            f.Database.Clock.GetUtcNow()
        );
        SubjectErasureStoreReport report = Assert.Single(
            await participant.EraseAsync(context, default)
        );
        Assert.Equal(3, report.Deleted);
        Assert.Equal(kept, Assert.Single(await f.RowsAsync()).Id);
        Assert.Equal(
            0,
            Assert
                .Single(await participant.EraseAsync(context, default))
                .Deleted
        );
    }

    private static AuditCheckpoint[] BadCheckpoints(
        string chainId,
        int count
    ) =>
        [
            .. Enumerable
                .Range(1, count)
                .Select(index => new AuditCheckpoint(
                    Guid.NewGuid(),
                    chainId,
                    1,
                    new string('0', 64),
                    index,
                    "unknown",
                    "ES256",
                    "signature"
                )),
        ];

    // Holds the walk until it is opened or the worker cancels it.
    private sealed class Gate
    {
        private readonly TaskCompletionSource _reached = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private readonly TaskCompletionSource _open = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        public static Gate In(VerificationFixture f)
        {
            var gate = new Gate();
            f.Source.DuringWalk = async token =>
            {
                gate._reached.TrySetResult();
                await gate._open.Task.WaitAsync(token);
            };
            return gate;
        }

        public Task ReachedAsync() => _reached.Task.WaitAsync(Guard);

        public void Open() => _open.TrySetResult();
    }

    // The verification failures of this test's flow; other tests share the
    // meter.
    private sealed class FailureCounter : IDisposable
    {
        private readonly AsyncLocal<bool> _mine = new() { Value = true };
        private readonly MeterListener _listener = new();

        public long Count { get; private set; }

        public FailureCounter()
        {
            _listener.InstrumentPublished = (instrument, listener) =>
            {
                if (instrument.Name == "tasselli.audit.verification_failures")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            };
            _listener.SetMeasurementEventCallback<long>(
                (_, value, _, _) =>
                {
                    if (_mine.Value)
                    {
                        Count += value;
                    }
                }
            );
            _listener.Start();
        }

        public void Dispose() => _listener.Dispose();
    }
}
