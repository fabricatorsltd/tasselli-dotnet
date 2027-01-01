using System.Diagnostics.Metrics;

namespace Tasselli.Push;

// The instruments of the "Tasselli.Push" meter. Tags never carry an app, a
// target or a payload.
internal static class PushMeter
{
    public static readonly Meter Meter = new("Tasselli.Push");

    private static readonly Counter<long> Sends = Meter.CreateCounter<long>(
        "tasselli.push.sends",
        description: "Pushes, by platform (apple, google or web) and outcome: sent, gone, rejected, limited, expired, stopped or failed."
    );

    public static void Count(PushPlatform platform, PushOutcome outcome) =>
        Sends.Add(
            1,
            new KeyValuePair<string, object?>(
                "platform",
                platform switch
                {
                    PushPlatform.Apple => "apple",
                    PushPlatform.Google => "google",
                    _ => "web",
                }
            ),
            new KeyValuePair<string, object?>("outcome", Name(outcome))
        );

    private static string Name(PushOutcome outcome) =>
        outcome switch
        {
            PushOutcome.Sent => "sent",
            PushOutcome.Gone => "gone",
            PushOutcome.Rejected => "rejected",
            PushOutcome.Limited => "limited",
            PushOutcome.Expired => "expired",
            PushOutcome.Stopped => "stopped",
            _ => "failed",
        };
}
