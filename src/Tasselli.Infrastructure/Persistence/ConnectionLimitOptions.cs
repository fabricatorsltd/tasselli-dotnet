namespace Tasselli.Infrastructure.Persistence;

public sealed class ConnectionLimitOptions
{
    /// <summary>
    /// The most instances of this host that run at once, with the extra ones of
    /// a rolling deployment. 1 by default.
    /// </summary>
    public int Instances { get; set; } = 1;

    /// <summary>
    /// The connections to keep free for migrations, backups, administration and
    /// other applications on the same server. 10 by default.
    /// </summary>
    public int ReservedConnections { get; set; } = 10;

    /// <summary>
    /// The connections the server accepts from this host. Null, the default,
    /// reads the limit from PostgreSQL. A value replaces that reading and
    /// applies to every server; set it for any other provider, and for
    /// a PostgreSQL server reached through a connection pooler.
    /// </summary>
    public int? ServerConnectionLimit { get; set; }

    /// <summary>
    /// How long after a check the next one runs, from one minute to one day,
    /// for a host that gains tenant databases while it runs. A repeated check
    /// logs only what changed since the one before. Null, the default, checks
    /// once at start.
    /// </summary>
    public TimeSpan? Interval { get; set; }

    internal bool TenantDatabases { get; set; }

    internal bool IsValid() =>
        Instances > 0
        && ReservedConnections >= 0
        && ServerConnectionLimit is null or > 0
        && (
            Interval is not { } interval
            || interval >= TimeSpan.FromMinutes(1)
                && interval <= TimeSpan.FromDays(1)
        );
}
