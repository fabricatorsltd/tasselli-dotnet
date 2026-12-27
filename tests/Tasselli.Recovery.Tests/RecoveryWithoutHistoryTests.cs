using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Attempts of one recovery of which some have a history and some do not: the
// operator repairs the log in between, or two processes are configured in two
// ways.
public sealed class RecoveryWithoutHistoryTests
{
    private const string Keys = "- API keys revoked after the restore point";
    private const string Erased = "People who were erased";
    private const string Again = "- An earlier attempt had no history";

    [Fact]
    public async Task An_attempt_with_the_history_repeats_the_steps_of_one_without_it()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step");
        var erasure = new FakeErasure("mail");
        FakeStep broken = Broken();
        RecoveryReport first = await fixture
            .Process([step, erasure, broken], Without)
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;
        ServiceProvider repaired = fixture.Process([step, erasure, broken]);
        await Assert.ThrowsAsync<InvalidOperationException>(
            repaired.StartAsync
        );
        RecoveryStateRecord row = (await fixture.RowAsync())!;

        RecoveryReport dry = await repaired.RunAsync(
            RecoveryFixture.Request() with
            {
                Apply = false,
            }
        );

        Assert.Equal(2, step.Runs.Count);
        Assert.Equal(row.Steps, (await fixture.RowAsync())!.Steps);
        Assert.Contains(Again, dry.ToText());

        RecoveryReport report = await repaired.RunAsync(
            RecoveryFixture.Request()
        );

        Assert.False(first.Succeeded);
        Assert.Contains(Keys, first.ToText());
        Assert.Contains(Erased, first.ToText());
        Assert.True(report.Succeeded);
        Assert.Equal(first.RunId, report.RunId);
        Assert.Equal(3, step.Runs.Count);
        Assert.False(step.Runs[^1].WithoutHistory);
        Assert.False(erasure.Runs[^1].WithoutHistory);
        Assert.Contains(Again, report.ToText());
        Assert.DoesNotContain(Keys, report.ToText());
        Assert.DoesNotContain(Erased, report.ToText());
        Assert.DoesNotContain(
            "withoutHistory",
            (await fixture.RowAsync())!.Steps
        );
        await repaired.StartAsync();
    }

    // Two attempts die, the first without the history. It leaves the mark of a
    // step, which the claim of the second takes away, or none.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task An_attempt_that_dies_leaves_the_line_to_the_next(
        bool marked
    )
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step", RecoveryStage.Product);
        FakeStep[] steps = marked ? [new("other"), step] : [step];
        foreach (bool history in new[] { false, true })
        {
            using var death = new CancellationTokenSource();
            step.Work = async (_, token) =>
            {
                await death.CancelAsync();
                token.ThrowIfCancellationRequested();
                throw new InvalidOperationException();
            };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                (
                    history
                        ? fixture.Process(steps)
                        : fixture.Process(steps, Without)
                ).RunAsync(RecoveryFixture.Request(), death.Token)
            );
        }
        step.Work = null;

        RecoveryReport report = await fixture
            .Process(steps)
            .RunAsync(RecoveryFixture.Request());

        Assert.True(report.Succeeded);
        Assert.Contains(Again, report.ToText());
        Assert.DoesNotContain(Keys, report.ToText());
        Assert.All(await fixture.MarksAsync(), mark =>
            Assert.False(mark.StartsWith(':'))
        );
    }

    // The log is repaired and the operator begins again from another point.
    [Theory]
    [InlineData(RecoveryPurpose.Production, true)]
    [InlineData(RecoveryPurpose.Copy, false)]
    public async Task A_new_beginning_still_says_what_an_attempt_without_it_left(
        RecoveryPurpose purpose,
        bool says
    )
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        FakeStep broken = Broken();
        await fixture
            .Process([broken], Without)
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;

        RecoveryReport report = await fixture
            .Process([broken], options =>
            {
                if (purpose == RecoveryPurpose.Copy)
                {
                    options.Environment = "copy";
                }
            })
            .RunAsync(
                RecoveryFixture.Request() with
                {
                    RestorePoint = RecoveryFixture.RestorePoint.AddMinutes(-1),
                    Purpose = purpose,
                    Restart = true,
                }
            );

        Assert.True(report.Succeeded);
        Assert.Equal(says, report.ToText().Contains(Again));
        Assert.All(await fixture.MarksAsync(), mark =>
            Assert.False(mark.StartsWith(':'))
        );
    }

    // What was done with the history is good for a process that has none.
    [Fact]
    public async Task An_attempt_without_the_history_keeps_what_one_with_it_did()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step");
        FakeStep broken = Broken();
        await fixture
            .Process([step, new FakeErasure("web"), broken])
            .RunAsync(RecoveryFixture.Request());
        var worker = new FakeErasure("web", "worker");

        RecoveryReport second = await fixture
            .Process([step, worker, broken], Without)
            .RunAsync(RecoveryFixture.Request());

        Assert.Single(step.Runs);
        Assert.Single(worker.Runs);
        // The one part that only this process has.
        Assert.Equal(["tasselli.erasure/worker"], await FlaggedAsync(fixture));
        Assert.Contains(Erased, second.ToText());

        broken.Work = null;
        RecoveryReport third = await fixture
            .Process([step, worker, broken])
            .RunAsync(RecoveryFixture.Request());

        Assert.True(third.Succeeded);
        Assert.Single(step.Runs);
        Assert.Equal(2, worker.Runs.Count);
        Assert.False(worker.Runs[^1].WithoutHistory);
        Assert.DoesNotContain(Erased, third.ToText());
        Assert.Empty(await FlaggedAsync(fixture));
    }

    // The process with the history can complete the run without the step of
    // the other one.
    [Fact]
    public async Task A_step_of_another_process_is_missing_until_it_runs_with_the_history()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var keys = new FakeStep("keys-of-worker");
        FakeStep broken = Broken();
        await fixture
            .Process([keys, broken], Without)
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;

        RecoveryReport web = await fixture
            .Process([broken])
            .RunAsync(RecoveryFixture.Request());

        Assert.True(web.Succeeded);
        ServiceProvider worker = fixture.Process([keys, broken]);
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(
                worker.StartAsync
            );
        Assert.Contains("keys-of-worker", error.Message);
        await worker.RunAsync(RecoveryFixture.Request());
        Assert.Equal(2, keys.Runs.Count);
        Assert.Equal(2, broken.Runs.Count);
        await worker.StartAsync();
    }

    // Hosts have worked on the database since, so its steps do not run again.
    [Fact]
    public async Task After_a_completed_recovery_nothing_runs_again()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step");
        var erasure = new FakeErasure();
        Assert.True(
            (
                await fixture
                    .Process([step, erasure], Without)
                    .RunAsync(RecoveryFixture.Request())
            ).Succeeded
        );
        ServiceProvider repaired = fixture.Process([step, erasure]);
        await repaired.StartAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            repaired.RunAsync(RecoveryFixture.Request())
        );
        await fixture
            .Process([step, erasure, new FakeStep("known")])
            .AcknowledgeAsync("known");

        // Steps that only a third process has: its first attempt has no
        // history, its second one does.
        var late = new FakeStep("late");
        FakeStep broken = Broken();
        IRecoveryStep[] steps =
        [
            step,
            erasure,
            new FakeStep("known"),
            late,
            broken,
        ];
        await fixture
            .Process(steps, Without)
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;
        RecoveryReport report = await fixture
            .Process(steps)
            .RunAsync(RecoveryFixture.Request());

        Assert.True(report.Succeeded);
        Assert.Single(step.Runs);
        Assert.Single(erasure.Runs);
        Assert.Equal(2, late.Runs.Count);
        // The recovery still has the steps that ran without a history.
        Assert.Contains(Keys, report.ToText());
        Assert.Contains(Erased, report.ToText());
        Assert.Equal(["step", "tasselli.erasure"], await FlaggedAsync(fixture));
        await repaired.StartAsync();
    }

    // Another attempt says it too, when the first one did the work.
    [Fact]
    public async Task A_later_attempt_still_names_what_is_unknown()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        FakeStep broken = Broken();
        await fixture
            .Process([new FakeStep("step"), new FakeErasure(), broken], Without)
            .RunAsync(RecoveryFixture.Request());
        broken.Work = null;

        // It has no eraser.
        RecoveryReport report = await fixture
            .Process([new FakeStep("step"), broken], Without)
            .RunAsync(RecoveryFixture.Request());

        Assert.True(report.Succeeded);
        Assert.Contains(Erased, report.ToText());
        Assert.Contains(Keys, report.ToText());
    }

    // A copy never reads the history.
    [Fact]
    public async Task A_copy_goes_on_whatever_the_process_says_about_the_history()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        var step = new FakeStep("step");
        FakeStep broken = Broken();
        RecoveryRequest copy = RecoveryFixture.Request() with
        {
            Purpose = RecoveryPurpose.Copy,
        };
        await fixture
            .Process([step, new FakeErasure(), broken], options =>
            {
                options.Environment = "test";
                options.WithoutHistory = true;
            })
            .RunAsync(copy);
        Assert.Empty(await FlaggedAsync(fixture));
        broken.Work = null;

        RecoveryReport report = await fixture
            .Process([step, new FakeErasure(), broken], options =>
                options.Environment = "test"
            )
            .RunAsync(copy);

        Assert.True(report.Succeeded);
        Assert.Single(step.Runs);
        Assert.DoesNotContain(Again, report.ToText());
    }

    private static void Without(RecoveryOptions options) =>
        options.WithoutHistory = true;

    private static FakeStep Broken() =>
        new("broken", RecoveryStage.Product)
        {
            Work = (_, _) => throw new TimeoutException(),
        };

    // The names that were recorded without a history.
    private static async Task<string[]> FlaggedAsync(RecoveryFixture fixture) =>
        [
            .. new RecoveryState
            {
                Environment = "",
                Steps = (await fixture.RowAsync())!.Steps,
            }
                .Marks()
                .Where(mark => mark.Value.WithoutHistory is not null)
                .Select(mark => mark.Key),
        ];
}
