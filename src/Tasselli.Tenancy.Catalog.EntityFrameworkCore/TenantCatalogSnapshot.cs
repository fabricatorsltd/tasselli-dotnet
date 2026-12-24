using Microsoft.EntityFrameworkCore;

namespace Tasselli.Tenancy.Catalog;

// Why a tenant database cannot be used, in the words the logs use.
internal enum TenantDatabaseFault
{
    Unreachable = 0,
    Timeout = 1,
    Identity = 2,
    Schema = 3,
    Credential = 4,
}

// A tenant database over the snapshots: what this process has checked of it
// outlives the read that listed it.
internal sealed class TenantDatabaseHandle(short index, string tenantId)
{
    private readonly TenantDatabaseRole[] _roles = [new(), new(), new()];

    public TenantDatabase Database { get; } = new(index);

    public string TenantId { get; } = tenantId;

    public TenantDatabaseRole Role(TenantDatabaseAccess access) =>
        _roles[(int)access];
}

// The checks of one database as one access role.
internal sealed class TenantDatabaseRole
{
    private volatile TenantDatabaseCheck? _checked;

    // Guards the members below; Checked is also read without it.
    public Lock Gate { get; } = new();

    // The last connection that reached the right database.
    public TenantDatabaseCheck? Checked
    {
        get => _checked;
        set => _checked = value;
    }

    public TenantDatabaseFailure? Failed { get; set; }

    public Task<TenantDatabaseOutcome>? Running { get; set; }

    // The options of the credential that was checked last, passed or not.
    public TenantDatabaseOptions? Prepared { get; set; }
}

// The options of one credential version, built once.
internal sealed class TenantDatabaseOptions(
    long version,
    string stored,
    DbContextOptions options
)
{
    public long Version { get; } = version;

    /// <summary>The sealed connection the options were built from.</summary>
    public string Sealed { get; } = stored;

    public DbContextOptions Options { get; } = options;
}

// A check that passed. It belongs to one instance of the database and one
// version of the credential.
internal sealed class TenantDatabaseCheck(
    Guid instanceId,
    TenantDatabaseOptions prepared,
    DateTimeOffset at
)
{
    public Guid InstanceId { get; } = instanceId;

    public long Version { get; } = prepared.Version;

    public DbContextOptions Options { get; } = prepared.Options;

    public DateTimeOffset At { get; } = at;
}

// A check that failed. Behind is a query that did not end in time: while it
// runs no other one starts with the same credential.
internal sealed class TenantDatabaseFailure(
    Guid instanceId,
    long version,
    TenantDatabaseFault fault,
    DateTimeOffset at,
    Task? behind
)
{
    public Guid InstanceId { get; } = instanceId;

    public long Version { get; } = version;

    public TenantDatabaseFault Fault { get; } = fault;

    public DateTimeOffset At { get; } = at;

    public Task? Behind { get; } = behind;
}

internal sealed class TenantDatabaseOutcome(
    TenantDatabaseCheck? passed,
    TenantDatabaseFailure? failed
)
{
    public TenantDatabaseCheck? Passed { get; } = passed;

    public TenantDatabaseFailure? Failed { get; } = failed;
}

// A listed tenant in one snapshot.
internal sealed class TenantCatalogEntry(
    TenantCatalogRow row,
    TenantDatabaseHandle handle
)
{
    public TenantDatabaseHandle Handle { get; } = handle;

    public TenantDatabase Database => Handle.Database;

    public string TenantId => Handle.TenantId;

    public bool IsActive => row.State == TenantState.Active;

    public Guid InstanceId => row.InstanceId;

    public TenantCredential Credential(TenantDatabaseAccess access) =>
        row.Credential(access);
}

// What one read of the catalog listed. Number orders the reads by their start,
// and ReadAt is the start too: what changed later may be missing.
internal sealed class TenantCatalogSnapshot
{
    private readonly Dictionary<short, TenantCatalogEntry> _byIndex;
    private readonly Dictionary<string, TenantCatalogEntry> _byTenant;

    public long Number { get; }

    public DateTimeOffset ReadAt { get; }

    /// <summary>The account database, then every active and suspended one.</summary>
    public IReadOnlyList<TenantDatabase> Databases { get; }

    public TenantCatalogSnapshot(
        TenantCatalogRead read,
        TenantCatalogSnapshot? previous
    )
    {
        Number = read.Number;
        ReadAt = read.At;
        Databases = read.Databases;
        _byIndex = new(read.Rows.Count);
        _byTenant = new(read.Rows.Count, StringComparer.Ordinal);
        foreach (TenantCatalogRow row in read.Rows)
        {
            TenantDatabaseHandle? known = previous?.Of(row.Index)?.Handle;
            var entry = new TenantCatalogEntry(
                row,
                known?.TenantId == row.TenantId
                    ? known
                    : new(row.Index, row.TenantId)
            );
            _byIndex.Add(row.Index, entry);
            // The table keeps the ids unique. A row changed by hand must not
            // make the catalog unreadable for the others, and the identity
            // check refuses the wrong database.
            _byTenant.TryAdd(row.TenantId, entry);
        }
    }

    public TenantCatalogEntry? Of(short index) =>
        _byIndex.GetValueOrDefault(index);

    public TenantCatalogEntry? Of(string tenantId) =>
        _byTenant.GetValueOrDefault(tenantId);
}

internal sealed class TenantCatalogRead(
    long number,
    DateTimeOffset at,
    IReadOnlyList<TenantCatalogRow> rows
)
{
    public long Number { get; } = number;

    public DateTimeOffset At { get; } = at;

    public IReadOnlyList<TenantCatalogRow> Rows { get; } = rows;

    public IReadOnlyList<TenantDatabase> Databases { get; } =
    [new(0), .. rows.Select(row => new TenantDatabase(row.Index))];
}
