namespace Tasselli.Realtime.SignalR;

/// <summary>Options of the immediate-close registry that AddTasselliRealtime adds to Tasselli session connections.</summary>
public sealed class TasselliRealtimeOptions
{
    /// <summary>How often every registered connection is authenticated again with the credentials of its handshake, 1 second to 1 hour; null turns the check off. Default 60 seconds.</summary>
    public TimeSpan? ReauthenticationInterval { get; set; } =
        TimeSpan.FromSeconds(60);

    /// <summary>Full runs the session authentication with the product's principal source; StoreOnly reads only the session row and its token.</summary>
    public RealtimeReauthenticationMode ReauthenticationMode { get; set; }

    /// <summary>Fails the start when only the in-process LocalSessionEndChannel is registered; otherwise the start logs a warning.</summary>
    public bool RequireDistributedChannel { get; set; }

    /// <summary>Most session end tombstones kept at once, 100 to 1 000 000; when full the oldest is dropped and connections that register in the next window are authenticated again. Default 10 000.</summary>
    public int TombstoneCapacity { get; set; } = 10_000;

    /// <summary>Most open hub connections of one session in this process, 1 to 1 000 000; one more is closed as it connects. Default 200.</summary>
    public int MaximumConnectionsPerSession { get; set; } = 200;

    /// <summary>Most open hub connections of one person in this process, in every session, 1 to 1 000 000; an impersonation counts for the staff member. Default 1000.</summary>
    public int MaximumConnectionsPerPerson { get; set; } = 1000;

    internal bool IsValid() =>
        (
            ReauthenticationInterval is null
            || ReauthenticationInterval >= TimeSpan.FromSeconds(1)
                && ReauthenticationInterval <= TimeSpan.FromHours(1)
        )
        && Enum.IsDefined(ReauthenticationMode)
        && TombstoneCapacity is >= 100 and <= 1_000_000
        && MaximumConnectionsPerSession is >= 1 and <= 1_000_000
        && MaximumConnectionsPerPerson is >= 1 and <= 1_000_000;
}

/// <summary>How the periodic check authenticates a connection again.</summary>
public enum RealtimeReauthenticationMode
{
    /// <summary>The whole session authentication, the product's ISessionPrincipalSource included.</summary>
    Full,

    /// <summary>The session row and its access token only, for a principal source that is expensive to call.</summary>
    StoreOnly,
}
