using System.Data.Common;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Tenancy.Catalog;

// The answer of one check: no fault when the database is the right one.
internal sealed class TenantDatabaseAnswer(
    TenantDatabaseOptions? prepared,
    TenantDatabaseFault? fault,
    string? errorType
)
{
    public TenantDatabaseOptions? Prepared { get; } = prepared;

    public TenantDatabaseFault? Fault { get; } = fault;

    public string? ErrorType { get; } = errorType;
}

// Opens the contexts of the tenant databases, each on a connection that was
// checked against the identity row (RFC 0017, Database identity).
internal sealed partial class TenantDatabases<TTenant>
    where TTenant : DbContext
{
    /// <summary>How long a failed check answers for the next callers.</summary>
    internal static readonly TimeSpan FailureMemory = TimeSpan.FromSeconds(5);

    private static readonly ObjectFactory<TTenant> Creating =
        ActivatorUtilities.CreateFactory<TTenant>([
            typeof(DbContextOptions<TTenant>),
        ]);

    // The database of every context this object created. A context the host
    // builds by itself has none, and writers refuse it.
    private readonly ConditionalWeakTable<
        DbContext,
        TenantDatabaseHandle
    > _opened = [];
    private readonly TenantCatalog _catalog;
    private readonly Action<DbContextOptionsBuilder, string> _configure;
    private readonly IServiceProvider _services;
    private readonly ILogger _logger;
    private readonly TenantInterceptor _interceptor;
    private readonly TenantCommandInterceptor _commands;

    /// <summary>How long one check may take, the opening of the connection included.</summary>
    internal TimeSpan CheckLimit { get; init; } = TimeSpan.FromSeconds(10);

    public TenantDatabases(
        TenantCatalog catalog,
        Action<DbContextOptionsBuilder, string> configure,
        IServiceProvider services,
        ILogger<TenantDatabases<TTenant>> logger
    )
    {
        _catalog = catalog;
        _configure = configure;
        _services = services;
        _logger = logger;
        _interceptor = new(this);
        _commands = new(this);
    }

    /// <summary>The index of the database a context was opened on; null for a context of somebody else.</summary>
    public short? IndexOf(DbContext context) =>
        _opened.TryGetValue(context, out TenantDatabaseHandle? handle)
            ? handle.Database.Index
            : null;

    /// <summary>A context on the database of the running tenant, as the application.</summary>
    public async Task<TTenant> CreateAsync(CancellationToken cancellationToken)
    {
        string tenantId = RequireTenant();
        TenantCatalogEntry entry = await _catalog.FindAsync(
            tenantId,
            cancellationToken
        ) ?? throw new TenantUnknownException();
        TenantDatabaseCheck check = await SettleAsync(
            entry,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        // The tenant can have ended while this waited.
        _ = RequireTenant();
        return Open(entry, check);
    }

    /// <summary>The same without a read: it needs a check that is still valid.</summary>
    public TTenant Create()
    {
        string tenantId = RequireTenant();
        TenantCatalogEntry entry = _catalog.Usable()?.Of(tenantId)
            ?? throw new TenantUnavailableException();
        return
            entry.Handle.Role(TenantDatabaseAccess.Application).Checked
                is { } check
            && check.InstanceId == entry.InstanceId
            && _catalog.IsWithin(check.At, _catalog.Settings.IdentityInterval)
            ? Open(entry, check)
            : throw new TenantUnavailableException(
                new InvalidOperationException(
                    "The database of the tenant has no check that is still valid. CreateDbContextAsync renews it."
                )
            );
    }

    /// <summary>A context on a database that was checked for the role.</summary>
    public TTenant Open(TenantCatalogEntry entry, TenantDatabaseCheck check)
    {
        TTenant context = Creating(_services, [check.Options]);
        _opened.Add(context, entry.Handle);
        return context;
    }

    /// <summary>
    /// The check of the current credential of a role, renewed when it is older
    /// than half of IdentityInterval. Throws TenantUnavailableException when
    /// the database cannot be used.
    /// </summary>
    public ValueTask<TenantDatabaseCheck> SettleAsync(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    ) =>
        Fresh(entry, access) is { } check
            ? ValueTask.FromResult(check)
            : new(CheckAsync(entry, access, cancellationToken));

    /// <summary>
    /// Checks a connection that the catalog does not list, or not yet. Null when
    /// it reaches the database that the row names.
    /// </summary>
    public async Task<TenantDatabaseFault?> ExamineAsync(
        TenantCatalogRow row,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        var entry = new TenantCatalogEntry(row, new(row.Index, row.TenantId));
        TenantDatabaseOutcome outcome = await RunCheckAsync(
                entry,
                access,
                entry.Handle.Role(access)
            )
            .WaitAsync(cancellationToken);
        return outcome.Failed?.Fault;
    }

    private static string RequireTenant() =>
        TenantFrame.Current?.TenantId ?? throw new TenantRequiredException();

    private TenantDatabaseCheck? Fresh(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access
    ) =>
        entry.Handle.Role(access).Checked is { } check
        && check.InstanceId == entry.InstanceId
        && check.Version == entry.Credential(access).Version
        && _catalog.IsWithin(check.At, _catalog.Settings.IdentityInterval / 2)
            ? check
            : null;

    // One check runs at a time for a database and a role, and the others wait
    // for it. The one that ran can have been for a credential another caller
    // read before or after this one, which then asks again.
    private async Task<TenantDatabaseCheck> CheckAsync(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        if (!_catalog.Reads(access))
        {
            throw new InvalidOperationException(
                $"This process does not read the {access} connections of the tenants; call RequireTenantDatabaseAccess for that role."
            );
        }
        TenantDatabaseRole role = entry.Handle.Role(access);
        long version = entry.Credential(access).Version;
        for (int round = 0; round < 3; round++)
        {
            Task<TenantDatabaseOutcome> running;
            lock (role.Gate)
            {
                if (Fresh(entry, access) is { } check)
                {
                    return check;
                }
                if (role.Running is { IsCompleted: false } other)
                {
                    running = other;
                }
                else if (
                    role.Failed is { } failed
                    && failed.InstanceId == entry.InstanceId
                    && failed.Version == version
                    && (
                        failed.Behind is { IsCompleted: false }
                        || _catalog.IsWithin(failed.At, FailureMemory)
                    )
                )
                {
                    break;
                }
                else
                {
                    running = role.Running = SharedWork.Run(() =>
                        RunCheckAsync(entry, access, role)
                    );
                }
            }
            TenantDatabaseOutcome outcome = await running.WaitAsync(
                cancellationToken
            );
            if (
                outcome.Passed is { } passed
                && passed.InstanceId == entry.InstanceId
                && passed.Version == version
            )
            {
                return passed;
            }
            if (
                outcome.Failed is { } refused
                && refused.InstanceId == entry.InstanceId
                && refused.Version == version
            )
            {
                break;
            }
        }
        throw new TenantUnavailableException();
    }

    // Never fails: a caller that stopped waiting leaves nothing unobserved.
    private async Task<TenantDatabaseOutcome> RunCheckAsync(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access,
        TenantDatabaseRole role
    )
    {
        // The start counts: the row can change while it is read.
        DateTimeOffset at = _catalog.Now();
        long version = entry.Credential(access).Version;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            _catalog.Stopping
        );
        limit.CancelAfter(CheckLimit);
        CancellationToken token = limit.Token;
        // On a thread of its own: some drivers block, or go on after a
        // cancellation.
        TenantDatabaseOptions? known = role.Prepared;
        Task<TenantDatabaseAnswer> query = Task.Run(
            () => QueryAsync(entry, access, known, token),
            CancellationToken.None
        );
        TenantDatabaseAnswer answer;
        try
        {
            answer = await query.WaitAsync(token);
        }
        catch (OperationCanceledException)
        {
            answer = new(null, TenantDatabaseFault.Timeout, null);
        }
        TenantDatabaseOutcome outcome;
        lock (role.Gate)
        {
            role.Prepared = answer.Prepared ?? role.Prepared;
            if (answer.Fault is { } reason)
            {
                var failed = new TenantDatabaseFailure(
                    entry.InstanceId,
                    version,
                    reason,
                    _catalog.Now(),
                    query.IsCompleted ? null : query
                );
                role.Failed = failed;
                outcome = new(null, failed);
                // The synchronous call must not go on with a database that
                // turned out to be the wrong one or too old.
                if (
                    reason
                        is TenantDatabaseFault.Identity
                            or TenantDatabaseFault.Schema
                    && role.Checked?.Version == version
                )
                {
                    role.Checked = null;
                }
            }
            else
            {
                var passed = new TenantDatabaseCheck(
                    entry.InstanceId,
                    answer.Prepared!,
                    at
                );
                role.Failed = null;
                // A caller with an older list can check an older credential.
                if (
                    role.Checked is not { } newer
                    || newer.InstanceId != entry.InstanceId
                    || newer.Version <= version
                    // An account database that went back to a backup names an
                    // older version again.
                    || _catalog
                        .Last?.Of(entry.Database.Index)
                        ?.Credential(access)
                        .Version == version
                )
                {
                    role.Checked = passed;
                }
                outcome = new(passed, null);
            }
        }
        if (
            answer.Fault is { } fault
            && !_catalog.Stopping.IsCancellationRequested
        )
        {
            Report(entry.Database.Index, access, fault, answer.ErrorType);
        }
        return outcome;
    }

    // Asks the database who it is; it never throws.
    private async Task<TenantDatabaseAnswer> QueryAsync(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access,
        TenantDatabaseOptions? known,
        CancellationToken cancellationToken
    )
    {
        TenantDatabaseOptions prepared;
        try
        {
            // After such a backup a version can name another connection.
            TenantCredential credential = entry.Credential(access);
            prepared =
                known is not null
                && known.Version == credential.Version
                && known.Sealed == credential.Sealed
                    ? known
                    : Prepare(entry, access);
        }
        catch (Exception error)
        {
            return new(
                null,
                TenantDatabaseFault.Credential,
                error.GetType().Name
            );
        }
        try
        {
            List<TenantIdentityRecord> rows;
            await using (
                TTenant context = Creating(_services, [prepared.Options])
            )
            {
                if (
                    context.Model.FindEntityType(typeof(TenantIdentityRecord))
                    is null
                )
                {
                    LogUnmapped(_logger, typeof(TTenant).Name);
                    return new(
                        prepared,
                        TenantDatabaseFault.Identity,
                        nameof(TenantMappingException)
                    );
                }
                rows = await context
                    .Set<TenantIdentityRecord>()
                    .AsNoTracking()
                    .IgnoreQueryFilters()
                    .OrderBy(row => row.Id)
                    .Take(2)
                    .ToListAsync(cancellationToken);
            }
            if (
                rows is not [var row]
                // Of the id, not of the stored hash: a row whose id was
                // changed by hand names another tenant.
                || row.TenantIdHash != TenantIdHashes.Of(entry.TenantId)
                || row.Index != entry.Database.Index
                || row.InstanceId != entry.InstanceId
            )
            {
                return new(prepared, TenantDatabaseFault.Identity, null);
            }
            return new(
                prepared,
                row.SchemaVersion < _catalog.Settings.RequiredSchemaVersion
                    ? TenantDatabaseFault.Schema
                    : null,
                null
            );
        }
        catch (Exception error)
        {
            return new(
                prepared,
                cancellationToken.IsCancellationRequested
                    ? TenantDatabaseFault.Timeout
                    : TenantDatabaseFault.Unreachable,
                error.GetType().Name
            );
        }
    }

    // The options of a credential are built once: every ConfigureDbContext of
    // the host and of the features, then the delegate with the connection.
    private TenantDatabaseOptions Prepare(
        TenantCatalogEntry entry,
        TenantDatabaseAccess access
    )
    {
        TenantCredential credential = entry.Credential(access);
        string stored = credential.Sealed
            ?? throw new InvalidOperationException(
                "No connection is stored for the role."
            );
        string connection = TenantConnectionSeal.Open(
            _services.GetRequiredService<ISecretProtector>(),
            entry.TenantId,
            entry.Database.Index,
            access,
            stored
        );
        var builder = new DbContextOptionsBuilder<TTenant>();
        builder.UseApplicationServiceProvider(_services);
        foreach (
            IDbContextOptionsConfiguration<TTenant> configuration in _services.GetServices<
                IDbContextOptionsConfiguration<TTenant>
            >()
        )
        {
            configuration.Configure(_services, builder);
        }
        _configure(builder, connection);
        builder.AddInterceptors(_interceptor, _commands);
        return new(credential.Version, stored, builder.Options);
    }

    private void Report(
        short index,
        TenantDatabaseAccess access,
        TenantDatabaseFault fault,
        string? errorType
    )
    {
        if (fault == TenantDatabaseFault.Identity && errorType is null)
        {
            TenantTelemetry.IdentityMismatches.Add(1);
            LogMismatch(_logger, index);
        }
        else
        {
            LogFailed(_logger, index, access, fault, errorType ?? "none");
        }
    }

    [LoggerMessage(
        Level = LogLevel.Critical,
        Message = "Tenant database {Index} does not hold the identity that the catalog names. It is not used."
    )]
    private static partial void LogMismatch(ILogger logger, short index);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Tenant database {Index} is unavailable for {Access}: {Fault} (error {ErrorType})."
    )]
    private static partial void LogFailed(
        ILogger logger,
        short index,
        TenantDatabaseAccess access,
        TenantDatabaseFault fault,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "{Context} does not map the identity row of a tenant database. Call ApplyTasselliTenantIdentity in OnModelCreating."
    )]
    private static partial void LogUnmapped(ILogger logger, string context);

    // A scoped context lives as long as the request, which can enter a
    // second tenant: it must not carry the first database into it.
    private void RequireOwnTenant(DbContext? context)
    {
        if (
            context is not null
            && TenantFrame.Current is { } frame
            && _opened.TryGetValue(context, out TenantDatabaseHandle? handle)
            && !string.Equals(
                handle.TenantId,
                frame.TenantId,
                StringComparison.Ordinal
            )
        )
        {
            throw new InvalidOperationException(
                "A context of one tenant is used inside another. Create a new context inside each tenant, from IDbContextFactory."
            );
        }
    }

    // A transaction keeps the connection open, so its opening alone would
    // miss the commands that follow in another tenant.
    private sealed class TenantCommandInterceptor(
        TenantDatabases<TTenant> databases
    ) : DbCommandInterceptor
    {
        public override DbCommand CommandInitialized(
            CommandEndEventData eventData,
            DbCommand result
        )
        {
            databases.RequireOwnTenant(eventData.Context);
            return result;
        }
    }

    // Sees the connections of the tenant contexts.
    private sealed class TenantInterceptor(TenantDatabases<TTenant> databases)
        : DbConnectionInterceptor
    {
        public override InterceptionResult ConnectionOpening(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result
        )
        {
            databases.RequireOwnTenant(eventData.Context);
            return result;
        }

        public override ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        )
        {
            databases.RequireOwnTenant(eventData.Context);
            return ValueTask.FromResult(result);
        }

        // The credential can have been replaced: the next caller finds the
        // new one instead of waiting for RefreshInterval.
        public override void ConnectionFailed(
            DbConnection connection,
            ConnectionErrorEventData eventData
        ) => databases._catalog.ReadSoon();

        public override Task ConnectionFailedAsync(
            DbConnection connection,
            ConnectionErrorEventData eventData,
            CancellationToken cancellationToken = default
        )
        {
            databases._catalog.ReadSoon();
            return Task.CompletedTask;
        }
    }
}
