namespace Fabricators.Detection.Drill;

// What UseFoundationHoneypots tells the drill: whether the source address is
// trusted (so hits count per source and a TEST-NET-2 partition has meaning),
// the threshold, and one path the middleware matches. Never set when the
// honeypots are not enabled.
internal sealed class DrillHoneypotProbe
{
    private HoneypotInfo? _info;

    public HoneypotInfo? Current => Volatile.Read(ref _info);

    public void Attach(bool trusted, int threshold, string samplePath) =>
        Volatile.Write(
            ref _info,
            new HoneypotInfo(trusted, threshold, samplePath)
        );

    public override string ToString() => "[drill honeypot probe]";
}

internal sealed record HoneypotInfo(
    bool Trusted,
    int Threshold,
    string SamplePath
)
{
    public override string ToString() => "[honeypot info]";
}
