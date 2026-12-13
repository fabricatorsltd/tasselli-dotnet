using System.Collections.Immutable;
using System.Text;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The hosted work of conditional access over a store double and a manual
// clock: the hourly rows, the flush on stop, the standing snapshot, the
// weekly permanent list, the purge and prune, and every failure path.
public sealed class AccessHostedWorkTests
{
    private static readonly DateTimeOffset MidHour = Now.AddMinutes(30);

    [Fact]
    public async Task AnHourIsWrittenOnceAfterItClosesAtTheInstantOfTheWrite()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);

        await rig.Work.TickAsync(default);
        Assert.Empty(rig.Store.Rows);
        rig.Clock.Now = Now.AddHours(1).AddSeconds(30);
        await rig.Work.TickAsync(default);
        await rig.Work.TickAsync(default);

        (RefusedHour hour, DateTimeOffset at) = Assert.Single(rig.Store.Rows);
        Assert.Equal("scanner", hour.BlockId);
        Assert.Equal(Now, hour.Start);
        Assert.Equal(Now.AddHours(1), hour.End);
        Assert.Equal(1, hour.Hits);
        Assert.Equal(rig.Clock.Now, at);
    }

    [Fact]
    public async Task StopFlushesTheOpenHourWithTheFlushInstantAsItsEnd()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        rig.Refusals.Refuse(HostCountry("IT"), null);
        rig.Clock.Now = MidHour.AddMinutes(7);

        await rig.Work.StopAsync(default);

        Assert.Equal(2, rig.Store.Rows.Count);
        Assert.All(rig.Store.Rows, row =>
        {
            Assert.Equal(Now, row.Hour.Start);
            Assert.Equal(rig.Clock.Now, row.Hour.End);
            Assert.Equal(rig.Clock.Now, row.At);
        });
    }

    [Fact]
    public async Task AStopThatCannotWriteNeitherThrowsNorLosesTheCount()
    {
        using var metrics = new AccessMetrics();
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        rig.Store.FailRows = true;

        await rig.Work.StopAsync(default);

        Assert.Empty(rig.Store.Rows);
        Assert.Equal(["refused_hours"], rig.Errors);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=refused_hours"),
            metrics.Seen
        );
        // The hour is kept and written by the next round.
        rig.Store.FailRows = false;
        rig.Clock.Now = Now.AddHours(1).AddMinutes(1);
        await rig.Work.TickAsync(default);
        Assert.Equal("scanner", Assert.Single(rig.Store.Rows).Hour.BlockId);
    }

    [Fact]
    public async Task AFailedRowIsRetriedAtTheNextTickAndTheRowsAfterItFollow()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("a"), null);
        rig.Refusals.Refuse(Block("b"), null);
        rig.Refusals.Refuse(Block("c"), null);
        rig.Clock.Now = Now.AddHours(1).AddSeconds(1);
        rig.Store.FailRowNumber = 2;

        await rig.Work.TickAsync(default);
        // The failed row is skipped, so the rows after it are written.
        Assert.Equal(["a", "c"], rig.Store.Rows.Select(r => r.Hour.BlockId!));
        Assert.Equal(["refused_hours"], rig.Errors);

        rig.Store.FailRowNumber = 0;
        rig.Clock.Now = rig.Clock.Now.AddMinutes(1);
        await rig.Work.TickAsync(default);
        Assert.Equal(
            ["a", "b", "c"],
            rig.Store.Rows.Select(r => r.Hour.BlockId!)
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task ARowThatAloneFailsIsDroppedAfterItsAttemptsAndNeverHoldsTheOthers()
    {
        using var metrics = new AccessMetrics();
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Store.FailBlock = "poison";
        rig.Refusals.Refuse(Block("poison"), null);
        rig.Refusals.Refuse(Block("a"), null);
        for (int hour = 1; hour <= 3; hour++)
        {
            rig.Clock.Now = Now.AddHours(hour).AddMinutes(1);
            await rig.Work.TickAsync(default);
            // The failed row comes back first and fails again; the row of
            // the hour that just closed is still written.
            rig.Refusals.Refuse(Block("b" + hour), null);
        }
        rig.Clock.Now = Now.AddHours(4).AddMinutes(1);
        await rig.Work.TickAsync(default);
        int calls = rig.Store.Calls;
        rig.Clock.Now = rig.Clock.Now.AddMinutes(1);
        await rig.Work.TickAsync(default);

        Assert.Equal(
            ["a", "b1", "b2", "b3"],
            rig.Store.Rows.Select(r => r.Hour.BlockId!)
                .Order(StringComparer.Ordinal)
        );
        Assert.Equal(
            ["refused_hours", "refused_hours", "refused_hours"],
            rig.Errors
        );
        Assert.Equal(calls, rig.Store.Calls);
        Assert.Contains(
            ("tasselli.access.refusals.dropped", "reason=attempts"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task AStoreThatIsDownKeepsEveryRowWithoutUsingItsAttempts()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        foreach (string id in new[] { "a", "b", "c", "d", "e" })
        {
            rig.Refusals.Refuse(Block(id), null);
        }
        rig.Store.FailRows = true;
        for (
            int minute = 1;
            minute <= 2 * AccessHostedWork.MaximumAttempts;
            minute++
        )
        {
            rig.Clock.Now = Now.AddHours(1).AddMinutes(minute);
            await rig.Work.TickAsync(default);
        }
        // A flush stops after MaximumFailures failures in a row.
        Assert.Equal(
            2
                * AccessHostedWork.MaximumAttempts
                * AccessHostedWork.MaximumFailures,
            rig.Store.Calls
        );

        rig.Store.FailRows = false;
        rig.Clock.Now = rig.Clock.Now.AddMinutes(1);
        await rig.Work.TickAsync(default);

        Assert.Equal(5, rig.Store.Rows.Count);
    }

    [Fact]
    public async Task AStopCancelledMidWriteKeepsTheRowsAndCountsNoError()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        using var cancelled = new CancellationTokenSource();
        rig.Store.BeforeRow = cancelled.Cancel;

        await rig.Work.StopAsync(cancelled.Token);

        Assert.Empty(rig.Errors);
        Assert.Empty(rig.Store.Rows);
        Assert.Equal(
            "scanner",
            Assert.Single(rig.Refusals.TakeClosed(MidHour)).BlockId
        );
    }

    [Fact]
    public async Task StartLearnsWhetherPartitionsAreKept()
    {
        using Rig rig = new(MidHour);
        rig.Store.CapturesSources = true;
        rig.Store.TruncatesSources = true;

        await rig.StartAsync();

        Assert.True(rig.Refusals.CaptureSources);
        Assert.True(rig.Refusals.TruncateSources);
        rig.Refusals.Refuse(Block("scanner"), "ip:203.0.113.7");
        Assert.Single(Assert.Single(rig.Refusals.TakeAll(MidHour)).Sources);
    }

    [Fact]
    public async Task TheStandingSnapshotIsWrittenAtStartAndEvery24HoursWithItsSignal()
    {
        using Rig rig = new(
            MidHour,
            Snapshot(
                standing:
                [
                    new StandingBlock("abuse", "Abuse", ["203.0.113.0/24"]),
                    new StandingBlock("scan", "Scan", ["198.51.100.0/24"]),
                ]
            )
        );

        await rig.StartAsync();

        (StandingSnapshot snapshot, DateTimeOffset at) = Assert.Single(
            rig.Store.Standing
        );
        Assert.Equal(2, snapshot.Count);
        Assert.Equal(rig.Snapshot.Blocks.Standing.Hash, snapshot.Hash);
        Assert.Equal(MidHour, at);
        SecuritySignal signal = Assert.Single(rig.Signals.Signals);
        Assert.Equal("tasselli.access.block.standing", signal.Rule);
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
        Assert.Equal("count=2 hash=" + snapshot.Hash, signal.Detail);

        rig.Clock.Now = MidHour.AddHours(23);
        await rig.Work.TickAsync(default);
        Assert.Single(rig.Store.Standing);
        rig.Clock.Now = MidHour.AddHours(24);
        await rig.Work.TickAsync(default);
        Assert.Equal(2, rig.Store.Standing.Count);
        Assert.Equal(2, rig.Signals.Signals.Count);
    }

    [Fact]
    public async Task AFailedStandingSnapshotIsRetriedAtTheNextTickAndSignalsOnlyOnce()
    {
        using Rig rig = new(MidHour);
        rig.Store.FailStanding = true;

        await rig.Work.StartAsync(default);
        Assert.Empty(rig.Signals.Signals);
        Assert.Equal(["standing_snapshot"], rig.Errors);

        rig.Store.FailStanding = false;
        rig.Clock.Now = MidHour.AddMinutes(1);
        await rig.Work.TickAsync(default);
        await rig.Work.TickAsync(default);

        Assert.Single(rig.Store.Standing);
        Assert.Single(rig.Signals.Signals);
        // An empty list is still a snapshot: its count shows a silent change.
        Assert.Equal(0, rig.Store.Standing[0].Snapshot.Count);
    }

    [Fact]
    public async Task PermanentBlocksAreListedWeeklyWithinTheDetailLimit()
    {
        using Rig rig = new(MidHour);
        rig.Store.Permanent = ["alpha", "beta"];

        await rig.StartAsync();

        SecuritySignal signal = Assert.Single(rig.Signals.Signals, s =>
            s.Rule == "tasselli.access.block.permanent"
        );
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
        Assert.Equal("alpha,beta", signal.Detail);
        rig.Clock.Now = MidHour.AddDays(6);
        await rig.Work.TickAsync(default);
        Assert.Single(rig.Signals.Signals, s =>
            s.Rule == "tasselli.access.block.permanent"
        );
        rig.Clock.Now = MidHour.AddDays(7);
        rig.Store.Permanent =
        [
            .. Enumerable.Range(0, 100).Select(n => "permanent-block-" + n),
        ];
        await rig.Work.TickAsync(default);

        SecuritySignal weekTwo = rig
            .Signals.Signals.Where(s =>
                s.Rule == "tasselli.access.block.permanent"
            )
            .Last();
        Assert.True(Encoding.UTF8.GetByteCount(weekTwo.Detail!) <= 400);
        Assert.StartsWith(
            "permanent-block-0,permanent-block-1,",
            weekTwo.Detail
        );
        Assert.Matches(@",\+\d+$", weekTwo.Detail);
    }

    [Fact]
    public async Task NoPermanentBlocksMeansNoSignalAndAFailedListIsRetried()
    {
        using Rig rig = new(MidHour);
        rig.Store.FailPermanent = true;

        await rig.StartAsync();
        Assert.Equal(["permanent"], rig.Errors);
        rig.Store.FailPermanent = false;
        rig.Clock.Now = MidHour.AddMinutes(1);
        await rig.Work.TickAsync(default);
        rig.Clock.Now = MidHour.AddDays(8);
        await rig.Work.TickAsync(default);

        Assert.DoesNotContain(rig.Signals.Signals, s =>
            s.Rule == "tasselli.access.block.permanent"
        );
        Assert.Equal(3, rig.Store.PermanentReads);
    }

    [Fact]
    public async Task ExpiredBlocksAndSideRowsAreCleanedEveryTenMinutes()
    {
        using Rig rig = new(MidHour);

        await rig.StartAsync();
        Assert.Equal(1, rig.Store.Purges);
        Assert.Equal(1, rig.Store.Prunes);
        rig.Clock.Now = MidHour.AddMinutes(9);
        await rig.Work.TickAsync(default);
        Assert.Equal(1, rig.Store.Purges);
        rig.Clock.Now = MidHour.AddMinutes(10);
        rig.Store.PruneAnswers = new Queue<int>([
            AccessHostedWork.SourceBatch,
            3,
        ]);
        await rig.Work.TickAsync(default);

        Assert.Equal(2, rig.Store.Purges);
        // A full batch asks for another; a short one stops.
        Assert.Equal(3, rig.Store.Prunes);
        Assert.Equal(MidHour.AddMinutes(10), rig.Store.PurgedAt.Last());
    }

    [Fact]
    public async Task APurgeThatFailsIsCountedAndThePruneStillRuns()
    {
        using var metrics = new AccessMetrics();
        using Rig rig = new(MidHour);
        rig.Store.FailPurge = true;
        rig.Store.FailPrune = true;

        await rig.StartAsync();

        Assert.Equal(
            ["prune", "purge"],
            rig.Errors.Order(StringComparer.Ordinal)
        );
        Assert.Equal(1, rig.Store.Prunes);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=purge"),
            metrics.Seen
        );
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=prune"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task RememberedFactorsArePurgedWithTheMaintenance()
    {
        using Rig rig = new(MidHour);

        await rig.StartAsync();
        rig.Clock.Now = MidHour.AddMinutes(9);
        await rig.Work.TickAsync(default);
        Assert.Equal([MidHour], rig.Remembered.PurgedAt);
        rig.Clock.Now = MidHour.AddMinutes(10);
        await rig.Work.TickAsync(default);

        Assert.Equal(
            [MidHour, MidHour.AddMinutes(10)],
            rig.Remembered.PurgedAt
        );
        Assert.Empty(rig.Errors);
    }

    [Fact]
    public async Task APurgeOfRememberedFactorsThatFailsIsCountedAndTheRestRuns()
    {
        using var metrics = new AccessMetrics();
        using Rig rig = new(MidHour);
        rig.Remembered.Fail = true;

        await rig.StartAsync();

        Assert.Equal(["purge_remembered"], rig.Errors);
        Assert.Equal(1, rig.Store.Purges);
        Assert.Equal(1, rig.Store.Prunes);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=purge_remembered"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task StartWritesOnlyTheStandingSnapshotAndTheFirstTickDoesTheRest()
    {
        using Rig rig = new(MidHour);
        rig.Store.Unreferable = [("tenant-1", "office-only")];
        rig.Store.Permanent = ["alpha"];

        await rig.Work.StartAsync(default);

        Assert.Single(rig.Store.Standing);
        Assert.Empty(rig.Reported);
        Assert.Equal(0, rig.Store.Purges);
        Assert.Equal(0, rig.Store.Prunes);
        Assert.Equal(0, rig.Store.PermanentReads);
        Assert.Equal(0, rig.Store.ReferenceReads);

        await rig.Work.TickAsync(default);
        await rig.Work.TickAsync(default);

        Assert.Single(rig.Store.Standing);
        Assert.Equal([("tenant-1", "office-only")], rig.Reported);
        Assert.Equal(1, rig.Store.ReferenceReads);
        Assert.Equal(1, rig.Store.Purges);
        Assert.Equal(1, rig.Store.PermanentReads);
    }

    [Fact]
    public async Task AFailedReferenceReadIsTriedAgainAtTheNextTick()
    {
        using Rig rig = new(MidHour);
        rig.Store.Unreferable = [("tenant-1", "office-only")];
        rig.Store.FailReferences = true;
        await rig.StartAsync();
        Assert.Equal(["references"], rig.Errors);

        rig.Store.FailReferences = false;
        await rig.Work.TickAsync(default);
        await rig.Work.TickAsync(default);

        Assert.Equal([("tenant-1", "office-only")], rig.Reported);
        Assert.Equal(2, rig.Store.ReferenceReads);
    }

    [Fact]
    public async Task APermanentIdLongerThanTheDetailIsOnlyCounted()
    {
        using Rig rig = new(MidHour);
        rig.Store.Permanent = [new string('x', 400), "beta"];

        await rig.StartAsync();

        Assert.Equal(
            "+2",
            Assert
                .Single(rig.Signals.Signals, s =>
                    s.Rule == "tasselli.access.block.permanent"
                )
                .Detail
        );
    }

    [Fact]
    public async Task TenantRulesThatNameAnUnreferableHostZoneAreReportedAtStart()
    {
        using Rig rig = new(MidHour);
        rig.Store.Unreferable = [("tenant-1", "office-only")];

        await rig.StartAsync();

        Assert.Equal([("tenant-1", "office-only")], rig.Reported);
    }

    [Fact]
    public async Task AStoreThatIsDownAtStartNeverStopsTheHost()
    {
        using Rig rig = new(MidHour);
        rig.Store.FailEverything = true;

        await rig.StartAsync();
        rig.Clock.Now = MidHour.AddMinutes(30);
        await rig.Work.TickAsync(default);
        await rig.Work.StopAsync(default);

        Assert.Contains("references", rig.Errors);
        Assert.Contains("purge", rig.Errors);
        Assert.Contains("standing_snapshot", rig.Errors);
    }

    [Fact]
    public async Task ARoundThatFindsAnotherRunningIsSkipped()
    {
        using Rig rig = new(MidHour);
        var gate = new TaskCompletionSource();
        rig.Store.HoldRows = gate.Task;
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        rig.Clock.Now = Now.AddHours(1).AddMinutes(1);

        Task first = rig.Work.TickAsync(default);
        await rig.Work.TickAsync(default);
        gate.SetResult();
        await first;

        Assert.Single(rig.Store.Rows);
    }

    [Fact]
    public async Task TheAddressWatchClosesItsWindowOnTheTick()
    {
        var signals = new RecordingSignalWriter();
        var clock = new ManualTime(Now);
        var watch = new AccessAddressWatch(clock, () => signals);
        var store = new FakeHostedStore();
        using var work = new AccessHostedWork(
            new AccessRefusals(clock, () => signals),
            store,
            Snapshot(),
            () => signals,
            clock,
            watch: watch
        );
        for (int request = 0; request < 30; request++)
        {
            watch.Request(true, true);
        }
        clock.Now = Now.AddMinutes(11);

        await work.TickAsync(default);

        Assert.Contains(signals.Signals, signal =>
            signal.Rule == "tasselli.access.address.unknown"
        );
    }

    [Fact]
    public async Task AFlushThatDropsNothingCountsNothing()
    {
        using var metrics = new AccessMetrics();
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        rig.Clock.Now = Now.AddHours(1).AddMinutes(1);

        await rig.Work.TickAsync(default);

        Assert.Single(rig.Store.Rows);
        Assert.DoesNotContain(metrics.Seen, seen =>
            seen.Name == "tasselli.access.refusals.dropped"
        );
    }

    [Fact]
    public async Task AStoreThatCancelsByItselfIsAFailure()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Refusals.Refuse(Block("scanner"), null);
        rig.Store.BeforeRow = () => throw new OperationCanceledException();
        rig.Clock.Now = Now.AddHours(1).AddMinutes(1);

        await rig.Work.TickAsync(default);

        Assert.Equal(["refused_hours"], rig.Errors);
    }

    [Fact]
    public async Task AStopCancelledWhileARoundRunsLeavesTheOpenHour()
    {
        using Rig rig = new(MidHour);
        var gate = new TaskCompletionSource();
        rig.Store.HoldMaintenance = gate.Task;
        Task round = rig.Work.TickAsync(default);
        rig.Refusals.Refuse(Block("scanner"), null);
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await rig.Work.StopAsync(cancelled.Token);

        Assert.Empty(rig.Refusals.TakeClosed(MidHour));
        gate.SetResult();
        await round;
        Assert.Equal(1, Assert.Single(rig.Refusals.TakeAll(MidHour)).Hits);
    }

    [Fact]
    public async Task ThePruneStopsAfterItsBatchesEvenWhenEachIsFull()
    {
        using Rig rig = new(MidHour);
        await rig.StartAsync();
        rig.Store.PruneAnswers = new Queue<int>(
            Enumerable.Repeat(AccessHostedWork.SourceBatch, 25)
        );
        rig.Clock.Now = MidHour.AddMinutes(10);

        await rig.Work.TickAsync(default);

        Assert.Equal(1 + 20, rig.Store.Prunes);
    }

    [Theory]
    [InlineData(372, false)]
    [InlineData(373, true)]
    public async Task APermanentIdIsKeptUpToTheDetailLimit(int length, bool cut)
    {
        using Rig rig = new(MidHour);
        string id = new('x', length);
        rig.Store.Permanent = [id];

        await rig.StartAsync();

        Assert.Equal(
            cut ? "+1" : id,
            Assert
                .Single(rig.Signals.Signals, s =>
                    s.Rule == "tasselli.access.block.permanent"
                )
                .Detail
        );
    }

    [Fact]
    public async Task ACutListCountsTheIdsLeftOut()
    {
        using Rig rig = new(MidHour);
        rig.Store.Permanent = ["alpha", new string('x', 400)];

        await rig.StartAsync();

        Assert.Equal(
            "alpha,+1",
            Assert
                .Single(rig.Signals.Signals, s =>
                    s.Rule == "tasselli.access.block.permanent"
                )
                .Detail
        );
    }

    private static AccessDecision Block(string id) =>
        new(AccessOutcome.Deny, null, "b:" + id, AccessReason.Block, null);

    private static AccessDecision HostCountry(string code) =>
        new(AccessOutcome.Deny, null, null, AccessReason.Country, null)
        {
            Country = code,
        };

    private sealed class Rig : IDisposable
    {
        public ManualTime Clock { get; }

        public FakeHostedStore Store { get; } = new();

        public FakeRememberedPurge Remembered { get; } = new();

        public RecordingSignalWriter Signals { get; } = new();

        public AccessRefusals Refusals { get; }

        public AccessPolicySnapshot Snapshot { get; }

        public AccessHostedWork Work { get; }

        public List<string> Errors { get; } = [];

        public List<(string TenantId, string RuleId)> Reported { get; } = [];

        public Rig(DateTimeOffset start, AccessPolicySnapshot? snapshot = null)
        {
            Clock = new ManualTime(start);
            Snapshot = snapshot ?? AccessPolicyTestSupport.Snapshot();
            Refusals = new AccessRefusals(Clock, () => Signals);
            Work = new AccessHostedWork(
                Refusals,
                Store,
                Snapshot,
                () => Signals,
                Clock,
                (operation, _) => Errors.Add(operation),
                faults => Reported.AddRange(faults),
                null,
                Remembered
            );
        }

        // The host start and the first tick, which the timer runs at once.
        public async Task StartAsync()
        {
            await Work.StartAsync(default);
            await Work.TickAsync(default);
        }

        public void Dispose() => Work.Dispose();
    }
}

internal sealed class FakeRememberedPurge : IRememberedFactorPurge
{
    public bool Fail { get; set; }

    public List<DateTimeOffset> PurgedAt { get; } = [];

    public Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        PurgedAt.Add(now);
        return Fail
            ? throw new InvalidOperationException("The purge failed.")
            : Task.FromResult(0);
    }
}

internal sealed class FakeHostedStore : IAccessHostedStore
{
    public bool CapturesSources { get; set; }

    public bool TruncatesSources { get; set; }

    public string? FailBlock { get; set; }

    public bool FailReferences { get; set; }

    // Holds every operation but the standing snapshot until it completes
    // or the token is cancelled.
    public Task? HoldMaintenance { get; set; }

    public int Calls { get; private set; }

    public int ReferenceReads { get; private set; }

    // How many operations reached HoldMaintenance.
    public int Holds { get; private set; }

    public List<(RefusedHour Hour, DateTimeOffset At)> Rows { get; } = [];

    public List<(
        StandingSnapshot Snapshot,
        DateTimeOffset At
    )> Standing { get; } = [];

    public bool FailRows { get; set; }

    public int FailRowNumber { get; set; }

    public Action? BeforeRow { get; set; }

    public bool FailStanding { get; set; }

    public bool FailPurge { get; set; }

    public bool FailPrune { get; set; }

    public bool FailPermanent { get; set; }

    public bool FailEverything { get; set; }

    public Task? HoldRows { get; set; }

    public int Purges { get; private set; }

    public int Prunes { get; private set; }

    public int PermanentReads { get; private set; }

    public List<DateTimeOffset> PurgedAt { get; } = [];

    public Queue<int> PruneAnswers { get; set; } = new();

    public ImmutableArray<string> Permanent { get; set; } = [];

    public ImmutableArray<(
        string TenantId,
        string RuleId
    )> Unreferable { get; set; } = [];

    public async Task WriteRefusedHourAsync(
        RefusedHour hour,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        Calls++;
        if (HoldRows is not null)
        {
            await HoldRows;
        }
        BeforeRow?.Invoke();
        cancellationToken.ThrowIfCancellationRequested();
        if (
            FailRows
            || FailEverything
            || Calls == FailRowNumber
            || FailBlock is not null && hour.BlockId == FailBlock
        )
        {
            throw new InvalidOperationException("The store is down.");
        }
        Rows.Add((hour, now));
    }

    public Task WriteStandingSnapshotAsync(
        StandingSnapshot snapshot,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        if (FailStanding || FailEverything)
        {
            throw new InvalidOperationException("The store is down.");
        }
        Standing.Add((snapshot, now));
        return Task.CompletedTask;
    }

    public async Task<int> PurgeExpiredBlocksAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        await HoldAsync(cancellationToken);
        Purges++;
        PurgedAt.Add(now);
        return FailPurge || FailEverything
            ? throw new InvalidOperationException("The store is down.")
            : 0;
    }

    public Task<int> PruneSourcesAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    )
    {
        Prunes++;
        return FailPrune || FailEverything
            ? throw new InvalidOperationException("The store is down.")
            : Task.FromResult(
                PruneAnswers.Count > 0 ? PruneAnswers.Dequeue() : 0
            );
    }

    public Task<ImmutableArray<string>> ListPermanentBlockIdsAsync(
        CancellationToken cancellationToken
    )
    {
        PermanentReads++;
        return FailPermanent || FailEverything
            ? throw new InvalidOperationException("The store is down.")
            : Task.FromResult(Permanent);
    }

    public async Task<
        ImmutableArray<(string TenantId, string RuleId)>
    > ListUnreferableHostReferencesAsync(CancellationToken cancellationToken)
    {
        await HoldAsync(cancellationToken);
        ReferenceReads++;
        return FailEverything || FailReferences
            ? throw new InvalidOperationException("The store is down.")
            : Unreferable;
    }

    private Task HoldAsync(CancellationToken cancellationToken)
    {
        if (HoldMaintenance is null)
        {
            return Task.CompletedTask;
        }
        Holds++;
        return HoldMaintenance.WaitAsync(cancellationToken);
    }
}
