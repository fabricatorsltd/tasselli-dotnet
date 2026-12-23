using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// The races of an approval (RFC 0011), over the in-memory store and the EF
// store on SQLite and on a server. A rival set on the store runs right before the write the
// first operation has already judged; the others run in parallel.
public sealed class DeviceKeyApprovalRaceTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private const string Refused = "Authentication.ApprovalRefused";
    private const string Mismatch = "Authentication.ApprovalMismatch";

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task TwoPhonesOpeningOneCodeHaveOneOwner(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string id = started.ApprovalId;

        string?[] outcomes = await ParallelAsync(6, index =>
            h.OpenAsync(id, "phone-" + index)
        );

        int owner = Array.IndexOf(outcomes, null);
        Assert.Single(outcomes, outcome => outcome is null);
        Assert.Equal(5, outcomes.Count(outcome => outcome == InvalidProof));
        for (int index = 0; index < outcomes.Length; index++)
        {
            Assert.Equal(
                index == owner ? null : InvalidProof,
                await DeviceKeyApprovalHarness.OutcomeAsync(() =>
                    h.NumberAsync(id, started.Number, "phone-" + index)
                )
            );
        }
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ARefusalThatLandsFirstStopsTheApproval(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        h.Store.BeforeUpdate = () => RefuseAsync(h, started);

        Assert.Equal(InvalidProof, await CodeAsync(() => h.SignAsync(message)));

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        string[] audit = await h.AuditAsync();
        Assert.Contains("Authentication.DeviceKeyApprovalReported", audit);
        Assert.DoesNotContain("Authentication.DeviceKeyApproved", audit);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AnApprovalThatLandsFirstStopsTheRefusal(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        h.Store.BeforeUpdate = () => h.SignAsync(message);

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => RefuseAsync(h, started))
        );

        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
        Assert.DoesNotContain(
            "Authentication.DeviceKeyApprovalReported",
            await h.AuditAsync()
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task APollAndARefusalInParallelNeverYieldAProof(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Numbered);

        string?[] outcomes = await ParallelAsync(6, index =>
            index == 0
                ? RefuseAsync(h, started)
                : h.PollAsync(started.ApprovalId)
        );

        Assert.Null(outcomes[0]);
        Assert.All(outcomes[1..], outcome =>
            Assert.True(outcome is null or Refused, outcome)
        );
        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        Assert.Empty((await h.AccountAsync()).Completions);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ARefusalAgainstARedemptionChangesNothing(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        string? refusal = null;
        h.Store.BeforeReserve = async () =>
            refusal = await CodeAsync(() => RefuseAsync(h, started));

        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);

        Assert.Equal(InvalidProof, refusal);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ANewCodeThatLandsFirstStopsTheApproval(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(old, ApprovalStep.Numbered)
        )!;
        DeviceKeyApprovalStarted? current = null;
        h.Store.BeforeUpdate = async () => current = await h.BeginAsync();

        Assert.Equal(InvalidProof, await CodeAsync(() => h.SignAsync(message)));

        Assert.DoesNotContain(
            "Authentication.DeviceKeyApproved",
            await h.AuditAsync()
        );
        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(old.ApprovalId))
        );
        await AssertRedeemableAsync(h, current!);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AnApprovalThatLandsBeforeANewCodeIsNotRedeemed(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(old, ApprovalStep.Numbered)
        )!;
        h.Store.BeforeUpdate = () => h.SignAsync(message);

        DeviceKeyApprovalStarted current = await h.BeginAsync();

        Assert.Contains(
            "Authentication.DeviceKeyApproved",
            await h.AuditAsync()
        );
        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(old.ApprovalId))
        );
        await AssertRedeemableAsync(h, current);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ANewCodeBeforeTheRedemptionRefusesIt(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        await h.AdvanceAsync(old, ApprovalStep.Approved);
        h.Store.BeforeReserve = () => h.BeginAsync();

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(old.ApprovalId))
        );

        Assert.Empty((await h.AccountAsync()).Completions);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ParallelPollsRedeemOneProof(ApprovalBackend backend)
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.AdvanceAsync(started, ApprovalStep.Approved);

        string?[] outcomes = await ParallelAsync(6, async _ =>
            Assert.Equal(
                DeviceKeyApprovalStatus.Consumed,
                (await h.PollAsync(started.ApprovalId)).Status
            )
        );

        Assert.Single(outcomes, outcome => outcome is null);
        Assert.Equal(5, outcomes.Count(outcome => outcome == InvalidProof));
        Assert.Single((await h.AccountAsync()).Completions);
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ParallelWrongNumbersSpendNoMoreThanTheMaximum(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        string wrong = started.Number == "10" ? "11" : "10";

        string?[] outcomes = await ParallelAsync(8, _ =>
            h.NumberAsync(started.ApprovalId, wrong)
        );

        Assert.Equal(2, outcomes.Count(outcome => outcome == Mismatch));
        Assert.Equal(1, outcomes.Count(outcome => outcome == Refused));
        Assert.Equal(5, outcomes.Count(outcome => outcome == InvalidProof));
        Assert.Equal(
            ["Authentication.DeviceKeyApprovalRefused"],
            await h.AuditAsync()
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ARightNumberThatLosesToTheLastWrongOneIsRefused(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        h.Options.MaximumNumberAttempts = 1;
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.OpenAsync(started.ApprovalId);
        string wrong = started.Number == "10" ? "11" : "10";
        h.Store.BeforeUpdate = async () =>
            Assert.Equal(
                Refused,
                await CodeAsync(() => h.NumberAsync(started.ApprovalId, wrong))
            );

        Assert.Equal(
            InvalidProof,
            await CodeAsync(() =>
                h.NumberAsync(started.ApprovalId, started.Number)
            )
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory, "none")]
    [InlineData(ApprovalBackend.Sqlite, "none")]
    [InlineData(ApprovalBackend.Memory, "live")]
    [InlineData(ApprovalBackend.Sqlite, "live")]
    [InlineData(ApprovalBackend.Memory, "expired")]
    [InlineData(ApprovalBackend.Sqlite, "expired")]
    public async Task ParallelBeginsLeaveOneCurrentApproval(
        ApprovalBackend backend,
        string previous
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        if (previous != "none")
        {
            await h.BeginAsync();
        }
        if (previous == "expired")
        {
            h.Clock.Advance(TimeSpan.FromMinutes(2));
        }

        DeviceKeyApprovalStarted[] begun = await Task.WhenAll(
            Enumerable.Range(0, 6).Select(_ => Task.Run(() => h.BeginAsync()))
        );

        List<DeviceKeyApprovalStarted> current = [];
        foreach (DeviceKeyApprovalStarted started in begun)
        {
            string? outcome = await DeviceKeyApprovalHarness.OutcomeAsync(() =>
                h.PollAsync(started.ApprovalId)
            );
            if (outcome is null)
            {
                current.Add(started);
                continue;
            }
            Assert.Equal(Refused, outcome);
            Assert.Equal(
                InvalidProof,
                await CodeAsync(() => h.OpenAsync(started.ApprovalId))
            );
        }
        await AssertRedeemableAsync(h, Assert.Single(current));
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory, false)]
    [InlineData(ApprovalBackend.Sqlite, false)]
    [InlineData(ApprovalBackend.Memory, true)]
    [InlineData(ApprovalBackend.Sqlite, true)]
    public async Task ABeginAfterAnExpiredPointerIsCurrent(
        ApprovalBackend backend,
        bool pruned
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted old = await h.BeginAsync();
        h.Clock.Advance(TimeSpan.FromMinutes(3));
        if (pruned)
        {
            await h.PruneAsync(DeviceKeyApprovalHarness.PointerId());
        }

        DeviceKeyApprovalStarted current = await h.BeginAsync();

        await AssertRedeemableAsync(h, current);
        Assert.NotNull(
            await DeviceKeyApprovalHarness.OutcomeAsync(() =>
                h.PollAsync(old.ApprovalId)
            )
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task AnApprovalWithoutItsPointerIsRefused(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        await h.PruneAsync(DeviceKeyApprovalHarness.PointerId());

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
        Assert.Equal(
            InvalidProof,
            await CodeAsync(() => h.OpenAsync(started.ApprovalId))
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task ARevokeAllDuringTheSignatureLeavesNothingToRedeem(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        h.Store.BeforeUpdate = () =>
            h.ChangeAsync(h.Subject, account =>
                account with
                {
                    SessionVersion = 1,
                }
            );

        await h.SignAsync(message);

        Assert.Equal(
            Refused,
            await CodeAsync(() => h.PollAsync(started.ApprovalId))
        );
    }

    [Theory]
    [InlineData(ApprovalBackend.Memory)]
    [InlineData(ApprovalBackend.Sqlite)]
    public async Task PollsDuringTheSignatureNeverLoseTheApproval(
        ApprovalBackend backend
    )
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        DeviceKeyChallenge message = (
            await h.AdvanceAsync(started, ApprovalStep.Numbered)
        )!;
        DeviceKeyApprovalPoll? during = null;
        h.Store.BeforeUpdate = async () =>
            during = await h.PollAsync(started.ApprovalId);

        await h.SignAsync(message);

        Assert.Equal(DeviceKeyApprovalStatus.Opened, during!.Status);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresTwoPhonesOpeningOneCodeHaveOneOwner() =>
        TwoPhonesOpeningOneCodeHaveOneOwner(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARefusalThatLandsFirstStopsTheApproval() =>
        ARefusalThatLandsFirstStopsTheApproval(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnApprovalThatLandsFirstStopsTheRefusal() =>
        AnApprovalThatLandsFirstStopsTheRefusal(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPollAndARefusalInParallelNeverYieldAProof() =>
        APollAndARefusalInParallelNeverYieldAProof(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARefusalAgainstARedemptionChangesNothing() =>
        ARefusalAgainstARedemptionChangesNothing(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANewCodeThatLandsFirstStopsTheApproval() =>
        ANewCodeThatLandsFirstStopsTheApproval(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnApprovalThatLandsBeforeANewCodeIsNotRedeemed() =>
        AnApprovalThatLandsBeforeANewCodeIsNotRedeemed(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresANewCodeBeforeTheRedemptionRefusesIt() =>
        ANewCodeBeforeTheRedemptionRefusesIt(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelPollsRedeemOneProof() =>
        ParallelPollsRedeemOneProof(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresParallelWrongNumbersSpendNoMoreThanTheMaximum() =>
        ParallelWrongNumbersSpendNoMoreThanTheMaximum(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARightNumberThatLosesToTheLastWrongOneIsRefused() =>
        ARightNumberThatLosesToTheLastWrongOneIsRefused(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresParallelBeginsLeaveOneCurrentApproval()
    {
        foreach (string previous in new[] { "none", "live", "expired" })
        {
            await ParallelBeginsLeaveOneCurrentApproval(
                ApprovalBackend.Server,
                previous
            );
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresABeginAfterAnExpiredPointerIsCurrent()
    {
        foreach (bool pruned in new[] { false, true })
        {
            await ABeginAfterAnExpiredPointerIsCurrent(
                ApprovalBackend.Server,
                pruned
            );
        }
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnApprovalWithoutItsPointerIsRefused() =>
        AnApprovalWithoutItsPointerIsRefused(ApprovalBackend.Server);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresARevokeAllDuringTheSignatureLeavesNothingToRedeem() =>
        ARevokeAllDuringTheSignatureLeavesNothingToRedeem(
            ApprovalBackend.Server
        );

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresPollsDuringTheSignatureNeverLoseTheApproval() =>
        PollsDuringTheSignatureNeverLoseTheApproval(ApprovalBackend.Server);

    private static Task RefuseAsync(
        DeviceKeyApprovalHarness h,
        DeviceKeyApprovalStarted started
    ) =>
        h.Phone.RefuseDeviceKeyApprovalAsync(started.ApprovalId, true, default);

    private static async Task AssertRedeemableAsync(
        DeviceKeyApprovalHarness h,
        DeviceKeyApprovalStarted started
    )
    {
        await h.AdvanceAsync(started, ApprovalStep.Approved);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    // The code each of the parallel calls was refused with, null for none.
    private static Task<string?[]> ParallelAsync(
        int count,
        Func<int, Task> action
    ) =>
        Task.WhenAll(
            Enumerable
                .Range(0, count)
                .Select(index =>
                    Task.Run(() =>
                        DeviceKeyApprovalHarness.OutcomeAsync(() =>
                            action(index)
                        )
                    )
                )
        );

    private static Task<string> CodeAsync(Func<Task> action) =>
        DeviceKeyApprovalHarness.CodeAsync(action);
}
