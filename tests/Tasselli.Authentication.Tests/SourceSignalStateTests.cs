using System.Globalization;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class SourceSignalStateTests
{
    private static readonly DateTimeOffset Now = new(
        2026,
        1,
        1,
        10,
        59,
        59,
        TimeSpan.Zero
    );

    [Fact]
    public void ASignalIsClaimedOncePerClockHour()
    {
        var state = new SourceSignalState();

        Assert.True(state.TryClaim(Signal(1), Now));
        Assert.False(state.TryClaim(Signal(1), Now));
        Assert.True(state.TryClaim(Signal(2), Now));
        Assert.True(state.TryClaim(Signal(1) with { Rule = "b" }, Now));
        Assert.True(
            state.TryClaim(
                Signal(1) with
                {
                    Severity = SecuritySeverity.Critical,
                },
                Now
            )
        );
        Assert.True(
            state.TryClaim(Signal(1) with { DecoyEntryId = Guid.Empty }, Now)
        );
        Assert.Equal(5, state.Count);

        Assert.True(state.TryClaim(Signal(1), Now.AddSeconds(1)));
        Assert.Equal(1, state.Count);
    }

    // Many networks in one hour: those past the bound share one claim per
    // signal, so nothing grows and no signal stays silent.
    [Fact]
    public void PastTheBoundNewNetworksShareOneClaimPerSignal()
    {
        var state = new SourceSignalState();
        for (int n = 0; n < SourceSignalState.MaximumClaims; n++)
        {
            Assert.True(state.TryClaim(Signal(n), Now));
        }

        int raised = Enumerable
            .Range(SourceSignalState.MaximumClaims, 10_000)
            .Count(n => state.TryClaim(Signal(n), Now));

        Assert.Equal(1, raised);
        Assert.False(state.TryClaim(Signal(0), Now));
        Assert.True(
            state.TryClaim(
                Signal(20_000) with
                {
                    DecoyEntryId = Guid.NewGuid(),
                },
                Now
            )
        );
        Assert.Equal(SourceSignalState.MaximumClaims + 2, state.Count);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(SourceSignalState.MaximumClaims)]
    public void AReleasedClaimCanBeTakenAgain(int held)
    {
        var state = new SourceSignalState();
        for (int n = 0; n < held; n++)
        {
            Assert.True(state.TryClaim(Signal(n), Now));
        }
        SourceSignal signal = Signal(held);

        Assert.True(state.TryClaim(signal, Now));
        Assert.False(state.TryClaim(signal, Now));
        state.Release(signal);

        Assert.True(state.TryClaim(signal, Now));
        Assert.False(state.TryClaim(signal, Now));
    }

    [Fact]
    public void ConcurrentRequestsOfOneNetworkClaimOnce()
    {
        var state = new SourceSignalState();
        int claimed = 0;

        Parallel.For(0, 10_000, _ =>
        {
            if (state.TryClaim(Signal(1), Now))
            {
                Interlocked.Increment(ref claimed);
            }
        });

        Assert.Equal(1, claimed);
    }

    private static SourceSignal Signal(int network) =>
        new(
            "ip:" + network.ToString(CultureInfo.InvariantCulture),
            "a",
            SecuritySeverity.Medium
        );
}
