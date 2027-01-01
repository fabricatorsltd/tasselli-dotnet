namespace Tasselli.Push.EntityFrameworkCore;

/// <summary>At most Count pushes in a window, which starts with its first one.</summary>
/// <param name="Count">The pushes of a window.</param>
/// <param name="Window">How long a window lasts, at most 3650 days.</param>
public sealed record PushLimit(int Count, TimeSpan Window);

/// <summary>The options of the phones.</summary>
public sealed class PushPhoneOptions
{
    private static readonly TimeSpan LongestWindow = TimeSpan.FromDays(3650);

    /// <summary>The authority of the sealed targets. A change makes the stored ones unreadable.</summary>
    public string ProtectionAuthority { get; set; } = "push";

    /// <summary>The handles one phone can have.</summary>
    public int HandlesPerPhone { get; set; } = 50;

    /// <summary>The limits of one handle.</summary>
    public IReadOnlyList<PushLimit> HandleLimits { get; set; } =
    [new(10, TimeSpan.FromHours(1)), new(40, TimeSpan.FromDays(1))];

    /// <summary>The limits of one phone, counted apart for each group.</summary>
    public IReadOnlyList<PushLimit> PhoneLimits { get; set; } =
    [new(60, TimeSpan.FromDays(1))];

    /// <summary>The limits of one group over all phones; none by default.</summary>
    public IReadOnlyList<PushLimit> GroupLimits { get; set; } = [];

    /// <summary>The windows the built-in limiter keeps in memory at most.</summary>
    public int LimiterWindows { get; set; } = 100_000;

    internal bool IsValid() =>
        !string.IsNullOrWhiteSpace(ProtectionAuthority)
        && ProtectionAuthority.Length <= 128
        && HandlesPerPhone >= 1
        && HandleLimits is not null
        && PhoneLimits is not null
        && GroupLimits is not null
        && HandleLimits
            .Concat(PhoneLimits)
            .Concat(GroupLimits)
            .All(limit =>
                limit is { Count: >= 1 }
                && limit.Window > default(TimeSpan)
                && limit.Window <= LongestWindow
            )
        && LimiterWindows
            >= HandleLimits.Count + PhoneLimits.Count + GroupLimits.Count;
}

/// <summary>The options of the background removal of phones.</summary>
public sealed class PushPhoneSweepOptions
{
    private static readonly TimeSpan LongestAge = TimeSpan.FromDays(3650);

    /// <summary>Without a use for longer than this, a phone is removed: 1 day to 3650 days.</summary>
    public TimeSpan SilentFor { get; set; } = TimeSpan.FromDays(90);

    /// <summary>Dead for this long, a phone is removed: at most 3650 days.</summary>
    public TimeSpan DeadFor { get; set; } = TimeSpan.FromDays(30);

    /// <summary>The time between two passes.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromHours(1);

    internal bool IsValid() =>
        SilentFor >= TimeSpan.FromDays(1)
        && SilentFor <= LongestAge
        && DeadFor >= TimeSpan.Zero
        && DeadFor <= LongestAge
        && Interval > TimeSpan.Zero
        && Interval <= TimeSpan.FromDays(1);
}
