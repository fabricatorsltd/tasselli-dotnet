namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>
/// Trusted host configuration of the webhook dispatcher. The delivery rules
/// (parallelism, in-flight caps, backoff, ages and retention) are in
/// WebhookOptions.
/// </summary>
public sealed class WebhookStoreOptions
{
    /// <summary>Whether this process fans out, sends and maintains webhooks; default true. False keeps publishing, management and erasure and leaves their rows for a process that dispatches; read once, when the webhook services are first resolved.</summary>
    public bool Dispatch { get; set; } = true;

    /// <summary>Databases passed at the same time; times Parallelism, the most deliveries a node sends at once; 1 to 256, default 4.</summary>
    public int DatabaseParallelism { get; set; } = 4;

    /// <summary>Interval of a database after a pass with work or a work hint, and the base of the idle doubling; 10 milliseconds to 1 minute, default 1 second.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Ceiling of the doubling interval of an idle database; PollInterval to 1 day, default 30 seconds.</summary>
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>The most scopes a claim reads and deliveries it takes per pass and database; the free sending slots, at most Parallelism, usually take fewer; 1 to 500, default 50.</summary>
    public int BatchSize { get; set; } = 50;

    /// <summary>How often a database runs the maintenance; 1 minute to 1 day, default 5 minutes.</summary>
    public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Redacted.</summary>
    public override string ToString() => "[webhook store options]";

    internal bool IsValid() =>
        DatabaseParallelism is >= 1 and <= 256
        && PollInterval >= TimeSpan.FromMilliseconds(10)
        && PollInterval <= TimeSpan.FromMinutes(1)
        && IdleInterval >= PollInterval
        && IdleInterval <= TimeSpan.FromDays(1)
        && BatchSize is >= 1 and <= 500
        && MaintenanceInterval >= TimeSpan.FromMinutes(1)
        && MaintenanceInterval <= TimeSpan.FromDays(1);
}
