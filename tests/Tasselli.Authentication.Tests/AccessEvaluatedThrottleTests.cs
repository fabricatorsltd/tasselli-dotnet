using System.Reflection;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The bound of the throttle of met AccessEvaluated rows, which is internal:
// reached by reflection, as no test host opens its key limit of sessions.
public sealed class AccessEvaluatedThrottleTests
{
    private static readonly Type Throttle =
        typeof(TasselliAccess).Assembly.GetType(
            "Tasselli.Authentication.AspNetCore.AccessEvaluatedThrottle",
            true
        )!;

    [Fact]
    public void AFullMapWritesTheRowOfAKeyItAlreadyHolds()
    {
        object throttle = Activator.CreateInstance(
            Throttle,
            new ManualTime(
                new DateTimeOffset(2026, 1, 5, 10, 30, 0, TimeSpan.Zero)
            )
        )!;
        MethodInfo take = Throttle.GetMethod(
            "TryTake",
            BindingFlags.NonPublic | BindingFlags.Instance
        )!;
        int maximum = (int)
            Throttle
                .GetField(
                    "MaximumKeys",
                    BindingFlags.NonPublic | BindingFlags.Static
                )!
                .GetValue(null)!;
        bool Take(Guid session) =>
            (bool)
                take.Invoke(
                    throttle,
                    [
                        AccessPoint.Refresh,
                        session,
                        null,
                        AccessOutcome.RequireMultiFactor,
                    ]
                )!;
        var first = Guid.NewGuid();
        Assert.True(Take(first));
        Assert.False(Take(first));

        for (int key = 1; key < maximum; key++)
        {
            Take(Guid.NewGuid());
        }

        // The map holds its limit: every row is written again, the first
        // key's included.
        Assert.True(Take(first));
    }
}
