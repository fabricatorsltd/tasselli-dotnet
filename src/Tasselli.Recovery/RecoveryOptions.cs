namespace Tasselli.Recovery;

/// <summary>What a process says about the database it expects.</summary>
public sealed class RecoveryOptions
{
    /// <summary>The name of this environment, such as "production"; required, 1 to 64 characters. A database of another environment stops the start.</summary>
    public string Environment { get; set; } = "";

    /// <summary>A number kept in the deployment configuration, the same for every process; required, 0 or more. Raise it by one before each restore: no process then starts until the recovery has run.</summary>
    public int? Generation { get; set; }

    /// <summary>Says that the host has no IRecoveryHistory. The recovery then disables every webhook subscription.</summary>
    public bool WithoutHistory { get; set; }

    /// <summary>How far the clocks of the database, the history and the old system can be apart; 5 minutes by default.</summary>
    public TimeSpan MaxClockSkew { get; set; } = TimeSpan.FromMinutes(5);
}
