using Microsoft.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements the signal store and the alert dispatcher spend.
public sealed class DetectionRoundTripTests
{
    [Fact]
    public async Task AFlushOpensNoSavepointForItsMarkers()
    {
        var savepoints = new SavepointCounter();
        await using var f = new SignalFixture(
            customize: builder => builder.AddInterceptors(savepoints)
        );

        await f.WriteAsync(
            f.Signal("rule.a", source: "10.0.0.1"),
            f.Signal("rule.b", source: "10.0.0.2")
        );

        Assert.NotEmpty(await f.MarkersAsync());
        Assert.Equal(0, savepoints.Created);
    }
}
