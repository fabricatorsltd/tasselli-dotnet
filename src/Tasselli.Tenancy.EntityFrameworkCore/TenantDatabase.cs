namespace Tasselli.Tenancy;

/// <summary>The database principal a feature opens a tenant database as.</summary>
public enum TenantDatabaseAccess
{
    /// <summary>The application principal: writes, inbox and change-log reads.</summary>
    Application = 0,

    /// <summary>The audit sealer principal.</summary>
    Sealer = 1,

    /// <summary>The audit retention principal; never used at request time.</summary>
    Retention = 2,
}

/// <summary>
/// One database behind an ITenantDatabaseRouter. Index is required, unique,
/// non-negative and stable across restarts and deployments: unsubscribe
/// tokens and audit partitions name it. The router is checked at start. Only
/// ITenantDatabaseRouter.AllAsync answers -1, which never opens: it stands for
/// the rows of the host's own list that name no database of their own.
/// </summary>
/// <param name="Index">The stable database index.</param>
public sealed record TenantDatabase(short Index)
{
    // The index that stands for the rows of the host's list that name no
    // database of their own.
    internal const short Unplaced = -1;

    // A row that breaks a rule of the list names this database: it is not
    // known which tenant it belongs to, so it cannot be opened.
    internal bool LeftOut { get; init; }
}
