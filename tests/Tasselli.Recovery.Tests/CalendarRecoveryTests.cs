using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Recovery;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// What the report says about calendars, on a host that has them beside
// mailboxes. The reports of a host with mailboxes only are in
// MailboxRecoveryTests, and have none of this.
public sealed class CalendarRecoveryTests
{
    private const string Notice =
        "Calendars disconnected after the restore point are connected again and can be read.";
    private const string Lost =
        "The consent of calendars connected after the restore point is lost here";
    private const string Erased =
        "The calendars they connected are connected again too.";

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_report_says_what_a_missing_history_leaves(
        bool history
    )
    {
        await using WholeHost whole = await WholeHost.CreateAsync();
        await whole.FillAsync();
        whole.Log();
        using IHost command = whole.Process(
            new WaitClock(WholeHost.RestorePoint.AddHours(1)),
            new()
            {
                Keys = whole.Keys,
                Generation = 1,
                More = services =>
                    services.Configure<RecoveryOptions>(options =>
                        options.WithoutHistory = !history
                    ),
            }
        );

        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded, report.ToText());
        Assert.Contains(Lost, report.ToText());
        Assert.Equal(!history, report.ToText().Contains(Notice));
        Assert.Equal(!history, report.ToText().Contains(Erased));
        // The history names one. That of the erased person keeps its row, ended.
        RecoveryStepResult step = report
            .Steps.Single(item => item.Name == RecoverySteps.Calendars)
            .Result;
        Assert.Equal(history ? 1 : 0, step.Counts["ended"]);
        Assert.Equal(history ? 2 : 3, step.Counts["kept google-calendar"]);
        Assert.DoesNotContain(whole.World.Calls, call => call.Contains("gone"));
    }
}
