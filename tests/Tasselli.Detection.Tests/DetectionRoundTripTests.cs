using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Detection.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements the signal store and the alert dispatcher spend.
public sealed class DetectionRoundTripTests
{
    [Fact]
    public async Task AFlushOpensNoSavepointForItsMarkers()
    {
        var savepoints = new SavepointCounter();
        await using var f = new SignalFixture(customize: builder =>
            builder.AddInterceptors(savepoints)
        );

        await f.WriteAsync(
            f.Signal("rule.a", source: "10.0.0.1"),
            f.Signal("rule.b", source: "10.0.0.2")
        );

        Assert.NotEmpty(await f.MarkersAsync());
        Assert.Equal(0, savepoints.Created);
    }

    [Fact]
    public async Task AFlushThatCommitsDeliveriesWakesTheDispatcherAndAQuietOneDoesNot()
    {
        await using var f = new SignalFixture();
        var wake = new AlertDispatchWake();
        var store = new EfSignalStore<SignalTestContext>(
            f,
            f.Crypto,
            f.SignalCodec,
            f.AlertCodec,
            f.Admission,
            Options.Create(f.Options),
            f.Clock,
            NullLogger<EfSignalStore<SignalTestContext>>.Instance,
            wake
        );

        await store.WriteAsync(
            [f.Signal("rule.a", source: "10.0.0.1")],
            default
        );

        Assert.NotEmpty(await f.DeliveryRowsAsync());
        Assert.True(
            await wake.WaitAsync(
                TimeSpan.FromSeconds(30),
                TimeProvider.System,
                default
            )
        );

        // The same signal again only counts on the marker: no new delivery.
        int rows = (await f.DeliveryRowsAsync()).Count;
        await store.WriteAsync(
            [f.Signal("rule.a", source: "10.0.0.1")],
            default
        );
        Assert.Equal(rows, (await f.DeliveryRowsAsync()).Count);
        Assert.False(
            await wake.WaitAsync(
                TimeSpan.FromMilliseconds(200),
                TimeProvider.System,
                default
            )
        );
    }
}
