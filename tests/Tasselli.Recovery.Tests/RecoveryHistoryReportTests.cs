using Tasselli.Application.Recovery;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// What the report says of the history it read. None of it stops a run: a
// history can be short because nothing happened.
public sealed class RecoveryHistoryReportTests
{
    private const string Ends = "Warning: the history ends at";
    private const string Empty = "- The history has no event since";
    private const string Named =
        "for each person that the history does not name";

    [Fact]
    public async Task A_history_up_to_the_stop_is_counted_without_a_warning()
    {
        RecoveryReport report = await RunAsync(
            new FakeHistory(new ApiKeyRevoked("a"), new ApiKeyRevoked("b"))
            {
                Newest = RecoveryFixture.RestorePoint.AddMinutes(20),
            }
        );

        Assert.Equal(2, report.HistoryEvents);
        string text = report.ToText();
        Assert.Contains(
            $"History: 2 events, newest entry {RecoveryFixture.RestorePoint.AddMinutes(20).UtcDateTime:u}",
            text
        );
        Assert.DoesNotContain(Ends, text);
        Assert.DoesNotContain(Empty, text);
        Assert.Contains(Named, text);
    }

    [Fact]
    public async Task A_history_that_ends_a_day_before_the_stop_gives_a_warning()
    {
        DateTimeOffset newest = RecoveryFixture.RestorePoint.AddDays(-2);
        RecoveryReport report = await RunAsync(
            new FakeHistory { Newest = newest }
        );

        Assert.Equal(newest, report.NewestHistoryEntry);
        string text = report.ToText();
        Assert.Contains(Ends, text);
        Assert.Contains(Empty, text);
    }

    [Fact]
    public async Task A_history_without_events_says_when_that_is_right()
    {
        string text = (await RunAsync(new FakeHistory())).ToText();

        Assert.Contains("History: 0 events, newest entry not known", text);
        Assert.Contains(Empty, text);
        Assert.DoesNotContain(Ends, text);

        // An entry after the restore point says that the log went on.
        text = (
            await RunAsync(
                new FakeHistory
                {
                    Newest = RecoveryFixture.RestorePoint.AddMinutes(1),
                }
            )
        ).ToText();
        Assert.DoesNotContain(Empty, text);
    }

    [Fact]
    public async Task A_run_without_a_history_has_no_count()
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        RecoveryReport report = await fixture
            .Process([], options => options.WithoutHistory = true)
            .RunAsync(RecoveryFixture.Request());

        Assert.Null(report.HistoryEvents);
        string text = report.ToText();
        Assert.DoesNotContain("History:", text);
        Assert.DoesNotContain(Named, text);
        Assert.Contains("replaced, removed or reset", text);
    }

    private static async Task<RecoveryReport> RunAsync(FakeHistory history)
    {
        await using RecoveryFixture fixture =
            await RecoveryFixture.CreateAsync();
        await fixture.SeedAsync();
        RecoveryReport report = await fixture
            .Process([], history: history)
            .RunAsync(RecoveryFixture.Request());
        Assert.True(report.Succeeded);
        return report;
    }
}
