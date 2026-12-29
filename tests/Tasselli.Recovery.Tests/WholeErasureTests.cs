using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Recovery;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

// The erasures of a recovery with the participants that the packages have.
public sealed class WholeErasureTests
{
    // The grant, and the tokens of the mailbox and of the calendars, stay with
    // the person until the provider answers: the run fails and is resumed, or
    // the operator accepts it and the product calls the eraser again after the
    // start.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_provider_that_is_down_leaves_the_erasure_to_repeat(
        bool accept
    )
    {
        await using WholeHost whole = await WholeHost.CreateAsync();
        await whole.FillAsync();
        whole.Log();
        await whole.ForgetAsync(WholeHost.Cam);
        whole.World.ProviderIsDown = true;
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        using IHost command = whole.Process(
            clock,
            new() { Keys = whole.Keys, Generation = 1 }
        );
        RecoveryRequest request = RecoveryFixture.Request() with
        {
            AcceptIncompleteErasures = accept,
        };

        RecoveryReport report = await command.RecoverAsync(request);

        Assert.True(report.Succeeded == accept, report.ToText());
        Assert.Equal(
            whole.Erasure.ErasureId,
            report.IncompleteErasures.Single()
        );
        // The calendar that was created for them waits for nobody.
        Assert.Equal(["grant", "mailbox", "calendar"], await whole.CamAsync());
        whole.World.ProviderIsDown = false;
        if (accept)
        {
            await command.CheckAsync();
            // The next try of the mailbox is not due before.
            clock.Advance(TimeSpan.FromMinutes(5));
            await whole.EraseAsync(command);
        }
        else
        {
            await Assert.ThrowsAsync<InvalidOperationException>(
                command.CheckAsync
            );
            report = await command.RecoverAsync(request);
            Assert.True(report.Succeeded, report.ToText());
            Assert.Empty(report.IncompleteErasures);
            await command.CheckAsync();
        }
        Assert.Empty(await whole.CamAsync());
        // No worker runs in the command.
        Assert.Equal(
            ["revoked box-cam", "revoked calendar-cam", "revoked cam"],
            whole.World.Calls.Order(StringComparer.Ordinal)
        );
    }

    // The backup is older than the decoys. The erasures read the registry
    // after its step, and the host starts on what the step wrote.
    [Fact]
    public async Task A_registry_without_rows_is_made_before_the_erasures()
    {
        await using WholeHost whole = await WholeHost.CreateAsync();
        await whole.FillAsync();
        whole.Log();
        await using (DbContext work = whole.Work())
        {
            Assert.Equal(
                64,
                await work.Set<DecoyRegistryShardRecord>().ExecuteDeleteAsync()
            );
        }
        var clock = new WaitClock(WholeHost.RestorePoint.AddHours(1));
        var process = new WholeProcess { Keys = whole.Keys, Generation = 1 };
        using IHost command = whole.Process(clock, process);

        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request()
        );

        Assert.True(report.Succeeded, report.ToText());
        Assert.Equal(
            64,
            report
                .Steps.Single(step => step.Name == "tasselli.decoys")
                .Result.Counts["created"]
        );
        Assert.Empty(await whole.CamAsync());
        using IHost host = whole.Process(
            new TestClock(clock.GetUtcNow()),
            process
        );
        await host.StartAsync();
        await host.StopAsync();
    }

    // The registry cannot say whether the person is a decoy.
    [Fact]
    public async Task A_registry_of_another_key_leaves_the_erasure_incomplete()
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
                Secret = 5,
            }
        );

        RecoveryReport report = await command.RecoverAsync(
            RecoveryFixture.Request() with
            {
                AcceptIncompleteErasures = true,
            }
        );

        Assert.False(report.Succeeded);
        Assert.Equal(
            whole.Erasure.ErasureId,
            report.IncompleteErasures.Single()
        );
        Assert.Contains(
            "tasselli.decoys/security_decoy_registry",
            report.Steps[^1].Result.Counts.Keys
        );
        await Assert.ThrowsAsync<InvalidOperationException>(command.CheckAsync);
    }
}
