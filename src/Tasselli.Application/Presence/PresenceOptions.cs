namespace Tasselli.Application.Presence;

/// <summary>
/// Trusted host configuration of document presence. AddTasselliPresence
/// checks IsValid at start.
/// </summary>
public sealed class PresenceOptions
{
    private static readonly TimeSpan MaximumEditingLifetime =
        TimeSpan.FromMinutes(5);

    /// <summary>How long a Viewing entry lives after its last write; 15 seconds to 10 minutes, default 60 seconds.</summary>
    public TimeSpan EntryLifetime { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>
    /// How long an Editing entry lives after its last write, so a hidden tab
    /// with unsaved changes stays listed; EntryLifetime to 5 minutes (or to
    /// EntryLifetime when that is longer), default 3 minutes.
    /// </summary>
    public TimeSpan EditingEntryLifetime { get; set; } =
        TimeSpan.FromMinutes(3);

    /// <summary>The beat interval answered to the page; 5 seconds to half of EntryLifetime, default 20 seconds.</summary>
    public TimeSpan BeatInterval { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>
    /// The least time between two writes of one entry, a state change
    /// included; 1 second to BeatInterval, default 5 seconds. A group change
    /// is written at once.
    /// </summary>
    public TimeSpan MinimumWriteInterval { get; set; } =
        TimeSpan.FromSeconds(5);

    /// <summary>
    /// The most live entries of one session, approximate under concurrent
    /// joins, and the most of its hub connections that watch at once; 1 to
    /// 200, default 20.
    /// </summary>
    public int MaximumResourcesPerSession { get; set; } = 20;

    /// <summary>The most viewers in one snapshot; 1 to 200, default 50.</summary>
    public int MaximumViewers { get; set; } = 50;

    /// <summary>How often each instance deletes expired entries; 1 second to 5 minutes, default 10 seconds.</summary>
    public TimeSpan SweepInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>How long the scope source and the authorizer may take; 1 to 30 seconds, default 5 seconds.</summary>
    public TimeSpan AuthorizerTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>How long one notice send may take; 100 milliseconds to 10 seconds, default 2 seconds.</summary>
    public TimeSpan NoticeTimeout { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>True when every value is within its bounds.</summary>
    public bool IsValid() =>
        Within(
            EntryLifetime,
            TimeSpan.FromSeconds(15),
            TimeSpan.FromMinutes(10)
        )
        && Within(
            EditingEntryLifetime,
            EntryLifetime,
            EntryLifetime > MaximumEditingLifetime
                ? EntryLifetime
                : MaximumEditingLifetime
        )
        && Within(BeatInterval, TimeSpan.FromSeconds(5), EntryLifetime / 2)
        && Within(MinimumWriteInterval, TimeSpan.FromSeconds(1), BeatInterval)
        && MaximumResourcesPerSession is >= 1 and <= 200
        && MaximumViewers is >= 1 and <= 200
        && Within(
            SweepInterval,
            TimeSpan.FromSeconds(1),
            TimeSpan.FromMinutes(5)
        )
        && Within(
            AuthorizerTimeout,
            TimeSpan.FromSeconds(1),
            TimeSpan.FromSeconds(30)
        )
        && Within(
            NoticeTimeout,
            TimeSpan.FromMilliseconds(100),
            TimeSpan.FromSeconds(10)
        );

    private static bool Within(
        TimeSpan value,
        TimeSpan minimum,
        TimeSpan maximum
    ) => value >= minimum && value <= maximum;
}
