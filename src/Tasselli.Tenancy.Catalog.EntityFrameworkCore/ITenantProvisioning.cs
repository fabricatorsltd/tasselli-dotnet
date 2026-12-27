namespace Tasselli.Tenancy.Catalog;

/// <summary>What a tenant can do once its database is ready.</summary>
public enum TenantStart
{
    /// <summary>Its requests and its background work run.</summary>
    Active = 0,

    /// <summary>Nothing runs until ResumeAsync, for example while RunMaintenanceAsync imports its data.</summary>
    Suspended = 1,
}

/// <summary>Settings of AddTasselliTenantProvisioning, checked when the host starts.</summary>
public sealed class TenantProvisioningOptions
{
    /// <summary>
    /// The access roles every tenant needs a connection for, Application by
    /// default. The provisioning process does not run the features, so it
    /// cannot learn them: add Sealer and Retention when other processes seal
    /// the audit trail or run its retention. Application cannot be removed.
    /// </summary>
    public ISet<TenantDatabaseAccess> RequiredAccess { get; } =
        new HashSet<TenantDatabaseAccess> { TenantDatabaseAccess.Application };

    internal bool IsValid() =>
        RequiredAccess.Contains(TenantDatabaseAccess.Application)
        && RequiredAccess.All(Enum.IsDefined);
}

/// <summary>
/// Creates, adopts, migrates, suspends and retires the tenant databases and
/// replaces their credentials. Only a separate process that no request reaches
/// uses it: its login writes the catalog, and its host code holds the
/// administrator credential. One operation at a time works on a tenant, across
/// processes: it holds the tenant with a lease of two minutes that it renews
/// while it runs, so the clocks of those processes must agree within seconds.
/// After a process that died, the tenant is free when the lease ends. An
/// operation without a result throws TenantProvisioningException when it is
/// refused or stops, TenantUnknownException for a tenant that does not exist or
/// was retired, and AuditException when its audit entry is refused. With the
/// audit trail registered, every change of a tenant adds an entry in the same
/// transaction; the account context then maps the audit tables.
/// </summary>
public interface ITenantProvisioning
{
    /// <summary>
    /// Creates the database of a new tenant, or goes on with a creation that
    /// stopped. Such a run keeps the stored connections and repeats the steps
    /// from 3 on, so a corrected host or a new RequiredSchemaVersion counts.
    /// From step 3 until step 5 it accepts a database with tables and no
    /// identity row, because a migration can have stopped half way: it does not
    /// notice when the host then opens such a database of another tenant.
    /// The tenant cannot be reached before the last step. A tenant that is ready, also a suspended
    /// one, is left as it is and its result has no error. The id of a retired
    /// tenant is refused.
    /// </summary>
    /// <param name="tenantId">The tenant id: 1 to 128 characters, not blank, no control characters. It is compared exactly.</param>
    /// <param name="start">Whether the tenant starts active or suspended.</param>
    /// <param name="cancellationToken">Stops the run; a later call goes on.</param>
    /// <returns>How far the tenant came.</returns>
    Task<TenantProvisioningResult> CreateAsync(
        string tenantId,
        TenantStart start,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Registers a tenant database that exists already, under the index its data
    /// names, and migrates it. Nothing in a database without an identity row can
    /// prove whose it is, so the caller answers for the connections: check a
    /// value that only this tenant has before the call. A database that another
    /// tenant created or adopted is refused. A call after an adoption that
    /// stopped stores the given connections again and repeats the steps from 3
    /// on. Later creations continue after the highest index.
    /// </summary>
    /// <param name="tenantId">The tenant id, as for CreateAsync.</param>
    /// <param name="index">The index of the database, 1 or more. An index in use is refused, also the one of a retired tenant.</param>
    /// <param name="connections">The connection strings of the database.</param>
    /// <param name="start">Whether the tenant starts active or suspended.</param>
    /// <param name="cancellationToken">Stops the run; a later call goes on.</param>
    /// <returns>How far the tenant came.</returns>
    Task<TenantProvisioningResult> AdoptAsync(
        string tenantId,
        short index,
        TenantConnections connections,
        TenantStart start,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Migrates every active and suspended tenant database. One that fails does
    /// not stop the others. A database without its identity row is not migrated.
    /// Read the results before you roll out code that raises
    /// RequiredSchemaVersion. A cancellation throws and gives no result; a
    /// second call migrates every database again. Throws
    /// TenantUnavailableException when the catalog cannot be read.
    /// </summary>
    /// <param name="parallelism">How many databases are migrated at a time, 1 or more.</param>
    /// <param name="cancellationToken">Stops the run.</param>
    /// <returns>One result for each database, by index.</returns>
    Task<IReadOnlyList<TenantProvisioningResult>> MigrateAllAsync(
        int parallelism,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Suspends an active tenant: its requests are refused and its mail,
    /// notifications and webhooks wait. Every node knows it within
    /// RefreshInterval, or MaximumStaleness while the catalog cannot be read.
    /// </summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <param name="cancellationToken">Stops the operation.</param>
    /// <returns>A task that ends when the state is stored.</returns>
    Task SuspendAsync(string tenantId, CancellationToken cancellationToken);

    /// <summary>Makes a suspended tenant active again.</summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <param name="cancellationToken">Stops the operation.</param>
    /// <returns>A task that ends when the state is stored.</returns>
    Task ResumeAsync(string tenantId, CancellationToken cancellationToken);

    /// <summary>
    /// States that the database of a tenant no longer exists: deletes its stored
    /// connections for good and keeps its row, so neither its id nor its index
    /// is used again. The tenant must be suspended, or its creation must not
    /// have ended. Suspend it, wait longer than MaximumStaleness and the longest
    /// unit of work, export the audit trail and drop the database before the
    /// call.
    /// </summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <param name="cancellationToken">Stops the operation.</param>
    /// <returns>A task that ends when the state is stored.</returns>
    Task RetireAsync(string tenantId, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the stored connection of one access role, or adds the one of a
    /// role that has none, after a check that it reaches the database of the
    /// tenant. Keep the old credential valid for longer than MaximumStaleness
    /// and the longest unit of work. It also corrects a wrong connection that
    /// stopped a creation at step 6.
    /// </summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <param name="access">The access role.</param>
    /// <param name="connection">The new connection string.</param>
    /// <param name="cancellationToken">Stops the operation.</param>
    /// <returns>A task that ends when the connection is stored.</returns>
    Task ReplaceConnectionAsync(
        string tenantId,
        TenantDatabaseAccess access,
        string connection,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Protects every stored connection again with the current key. That key
    /// can still be under the old certificate: before a certificate is
    /// replaced, add a key under the new one and wait until it is current and
    /// every process has read it. It goes on after a tenant that fails and
    /// throws at the end. A call that ends without an exception does not prove
    /// that the old certificate can go: run it once more in a process that has
    /// only the new one. Keep the old keys, because other stored values can
    /// need them.
    /// </summary>
    /// <param name="cancellationToken">Stops the run.</param>
    /// <returns>A task that ends when every connection is stored again.</returns>
    Task ResealAsync(CancellationToken cancellationToken);

    /// <summary>
    /// Runs work in an active or suspended tenant, for example an import. Inside
    /// it the IDbContextFactory of the tenant context opens the database of the
    /// tenant. It does not hold the tenant: another operation can migrate or
    /// suspend it meanwhile. An exception of the work reaches the caller. Throws
    /// TenantUnavailableException when the catalog or the database cannot be
    /// used.
    /// </summary>
    /// <param name="tenantId">The tenant id.</param>
    /// <param name="work">The work. The tenant ends with it.</param>
    /// <param name="cancellationToken">Passed to the work.</param>
    /// <returns>A task that ends with the work.</returns>
    Task RunMaintenanceAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    );
}

/// <summary>How far CreateAsync, AdoptAsync or MigrateAllAsync brought a tenant. Its text does not name the tenant.</summary>
/// <param name="TenantId">The tenant id.</param>
/// <param name="LastStep">
/// The last step that this run completed, 0 when there is none: 1 the index is
/// reserved, 2 the connections are stored, 3 the database is examined, 4
/// migrated, 5 has its identity row, 6 opens with every role, 7 the tenant is
/// ready. A run that goes on repeats steps, so it can stop at a lower one than
/// the run before. A creation or an adoption that was refused tells the last
/// recorded step.
/// MigrateAllAsync runs the steps 3 to 5.
/// </param>
/// <param name="ErrorType">
/// Null when nothing failed. Otherwise the type of the exception, never its
/// message, or a reason of Tasselli: Busy, another operation works on the
/// tenant; LeaseLost, another one took the tenant over or the catalog did not
/// answer before the lease ended; Retired; OtherOrigin, a creation
/// cannot go on with an adoption nor the reverse; IdInUse, a tenant has an id
/// that differs only in letter case or in spaces at the end; IndexInUse;
/// NoIndexLeft, after 32,767; OtherConnections, the tenant is adopted already with other ones;
/// ConnectionMissing, a role of RequiredAccess has none; NotEmpty, the new
/// database has tables and no identity row; IdentityMissing; Identity, it is the
/// database of another tenant; Schema, it is below RequiredSchemaVersion;
/// Unreachable, Timeout and Credential, a stored connection does not open; or
/// the code of an audit error.
/// </param>
public sealed record TenantProvisioningResult(
    string TenantId,
    int LastStep,
    string? ErrorType
)
{
    /// <inheritdoc />
    public override string ToString() =>
        FormattableString.Invariant(
            $"[tenant provisioning result: step {LastStep}, error {ErrorType ?? "none"}]"
        );
}
