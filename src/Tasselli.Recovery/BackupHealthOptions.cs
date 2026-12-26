namespace Tasselli.Recovery;

/// <summary>The backups that the health check watches.</summary>
public sealed class BackupHealthOptions
{
    internal List<BackupRule> Rules { get; } = [];

    /// <summary>Watches the backup of this name. The last success can be at most maximumAge old, and with maximumRestoreTestAge the last restore test at most that old. Throws for an empty or repeated name and for an age that is not positive. The name appears in the health check and in the metrics.</summary>
    public void Add(
        string name,
        TimeSpan maximumAge,
        TimeSpan? maximumRestoreTestAge = null
    )
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
            maximumAge,
            TimeSpan.Zero
        );
        if (maximumRestoreTestAge is { } testAge)
        {
            ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(
                testAge,
                TimeSpan.Zero,
                nameof(maximumRestoreTestAge)
            );
        }
        if (Rules.Exists(rule => rule.Name == name))
        {
            throw new ArgumentException(
                "The backup is already added.",
                nameof(name)
            );
        }
        Rules.Add(new(name, maximumAge, maximumRestoreTestAge));
    }
}

internal sealed record BackupRule(
    string Name,
    TimeSpan MaximumAge,
    TimeSpan? MaximumRestoreTestAge
);
