using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Tenancy.Catalog;

// Decides the order of the steps on a tenant database and records each one
// (RFC 0017, Create and migrate). The host's code runs between two catalog
// writes, and a step that was not recorded runs again.
internal sealed partial class TenantProvisioning<TAccount, TTenant>(
    TenantCatalogStore<TAccount> store,
    TenantOwnerDatabase<TTenant> owners,
    ITenantDatabaseHost<TTenant> host,
    TenantDatabases<TTenant> databases,
    TenantCatalog catalog,
    TenantProvisioningAudit audit,
    ISecretProtector protector,
    IOptions<TenantProvisioningOptions> options,
    ILogger<ITenantProvisioning> logger
) : ITenantProvisioning
    where TAccount : DbContext
    where TTenant : DbContext
{
    private static readonly TenantDatabaseAccess[] Roles =
        Enum.GetValues<TenantDatabaseAccess>();

    public Task<TenantProvisioningResult> CreateAsync(
        string tenantId,
        TenantStart start,
        CancellationToken cancellationToken
    )
    {
        RequireValid(tenantId);
        RequireDefined(start);
        return ReportAsync(
            tenantId,
            progress =>
                ProvisionAsync(
                    tenantId,
                    null,
                    null,
                    start,
                    progress,
                    cancellationToken
                ),
            cancellationToken
        );
    }

    public Task<TenantProvisioningResult> AdoptAsync(
        string tenantId,
        short index,
        TenantConnections connections,
        TenantStart start,
        CancellationToken cancellationToken
    )
    {
        RequireValid(tenantId);
        // Index 0 is the account database.
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(index);
        ArgumentNullException.ThrowIfNull(connections);
        ArgumentException.ThrowIfNullOrWhiteSpace(connections.Application);
        RequireDefined(start);
        return ReportAsync(
            tenantId,
            progress =>
                ProvisionAsync(
                    tenantId,
                    index,
                    connections,
                    start,
                    progress,
                    cancellationToken
                ),
            cancellationToken
        );
    }

    public async Task<IReadOnlyList<TenantProvisioningResult>> MigrateAllAsync(
        int parallelism,
        CancellationToken cancellationToken
    )
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(parallelism, 1);
        IReadOnlyList<TenantCatalogRow> rows = (
            await catalog.ReadAsync(cancellationToken)
        ).Rows;
        var results = new TenantProvisioningResult[rows.Count];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, rows.Count),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = parallelism,
                CancellationToken = cancellationToken,
            },
            async (position, token) =>
            {
                string tenantId = rows[position].TenantId;
                results[position] = await ReportAsync(
                    tenantId,
                    progress => MigrateReadyAsync(tenantId, progress, token),
                    token
                );
            }
        );
        return results;
    }

    public Task SuspendAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        SetStateAsync(
            tenantId,
            TenantState.Suspended,
            TenantProvisioningAudit.Suspended,
            cancellationToken
        );

    public Task ResumeAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        SetStateAsync(
            tenantId,
            TenantState.Active,
            TenantProvisioningAudit.Resumed,
            cancellationToken
        );

    public async Task RetireAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        await ChangeAsync(
            tenantId,
            // Its database can still be in use, and an id is never given back.
            row =>
                row.State == TenantState.Active
                    ? throw new TenantProvisioningException(
                        TenantProvisioningException.NotSuspended,
                        "An active tenant is not retired. Suspend it first."
                    )
                    : row.State != TenantState.Retired,
            lease =>
                lease.WriteAsync(
                    async (context, row, token) =>
                    {
                        foreach (TenantDatabaseAccess access in Roles)
                        {
                            await RemoveConnectionAsync(
                                context,
                                row.Index,
                                access,
                                token
                            );
                        }
                        await ChangeStateAsync(
                            context,
                            row,
                            TenantState.Retired,
                            TenantProvisioningAudit.Retired,
                            token
                        );
                    }
                ),
            cancellationToken
        );
        await ReadCatalogAsync();
    }

    public async Task ReplaceConnectionAsync(
        string tenantId,
        TenantDatabaseAccess access,
        string connection,
        CancellationToken cancellationToken
    )
    {
        if (!Enum.IsDefined(access))
        {
            throw new ArgumentOutOfRangeException(nameof(access));
        }
        ArgumentException.ThrowIfNullOrWhiteSpace(connection);
        await ChangeAsync(
            tenantId,
            NotRetired,
            lease => ReplaceAsync(lease, access, connection),
            cancellationToken
        );
        await ReadCatalogAsync();
    }

    public async Task ResealAsync(CancellationToken cancellationToken)
    {
        int left = 0;
        foreach (
            (short index, string tenantId) in await GuardAsync(
                () => store.TenantsWithConnectionsAsync(cancellationToken),
                cancellationToken
            )
        )
        {
            try
            {
                await ChangeAsync(
                    tenantId,
                    // Retired since the list was read: nothing is stored.
                    row => row.State != TenantState.Retired,
                    ResealAsync,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error
                        is TenantProvisioningException
                            or TenantAccessException
                            or AuditException
                )
            {
                left++;
                LogNotResealed(logger, index, ReasonOf(error));
            }
        }
        if (left > 0)
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.ResealIncomplete,
                FormattableString.Invariant(
                    $"The connections of {left} tenant databases were not protected again; the log names each index. Keep the old key and run it again."
                )
            );
        }
    }

    public async Task RunMaintenanceAsync(
        string tenantId,
        Func<CancellationToken, Task> work,
        CancellationToken cancellationToken
    )
    {
        RequireValid(tenantId);
        ArgumentNullException.ThrowIfNull(work);
        TenantFrame.RequireEnterable(tenantId);
        // A new read: the tenant can be one that was created a moment ago.
        _ = await catalog.ReadAsync(cancellationToken);
        TenantCatalogEntry entry = await catalog.FindAsync(
            tenantId,
            cancellationToken
        ) ?? throw new TenantUnknownException();
        _ = await databases.SettleAsync(
            entry,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        await TenantFrame.RunAsync(tenantId, work, cancellationToken);
    }

    // Steps 1 to 7.
    private async Task ProvisionAsync(
        string tenantId,
        short? index,
        TenantConnections? given,
        TenantStart start,
        Progress progress,
        CancellationToken cancellationToken
    )
    {
        TenantLease<TAccount>? held = await EnterAsync(
            tenantId,
            index,
            progress,
            cancellationToken
        );
        if (held is null)
        {
            if (given is not null)
            {
                await RequireStoredAsync(
                    tenantId,
                    index!.Value,
                    given,
                    cancellationToken
                );
            }
            return;
        }
        await using TenantLease<TAccount> lease = held;
        progress.Of(lease.Row);
        // From here on the result tells what this run did, not what an earlier
        // one recorded: the step that failed is always the next one.
        progress.Step = TenantProvisioningStep.Reserved;
        // An adoption that goes on uses the connections of this call, which
        // can correct the ones that stopped the last one.
        if (
            lease.Row.Step < TenantProvisioningStep.Connected
            || given is not null
        )
        {
            await ConnectAsync(lease, given);
        }
        progress.Step = TenantProvisioningStep.Connected;
        // Every run repeats the steps 3 to 6: the host's code and
        // RequiredSchemaVersion can have changed since they were recorded.
        await MigrateAsync(
            lease,
            lease.Row.Step >= TenantProvisioningStep.Identified
                    ? TenantUnidentified.Refused
                : given is not null
                || lease.Row.Step >= TenantProvisioningStep.Examined
                    ? TenantUnidentified.Accepted
                : TenantUnidentified.Empty,
            progress
        );
        await OpenAsync(lease);
        await RecordAsync(lease, TenantProvisioningStep.Opened);
        progress.Step = TenantProvisioningStep.Opened;
        await lease.WriteAsync(
            async (context, row, token) =>
            {
                row.Step = TenantProvisioningStep.Completed;
                await ChangeStateAsync(
                    context,
                    row,
                    start == TenantStart.Active
                        ? TenantState.Active
                        : TenantState.Suspended,
                    start == TenantStart.Active
                        ? TenantProvisioningAudit.Activated
                        : TenantProvisioningAudit.Suspended,
                    token
                );
            }
        );
        progress.Step = TenantProvisioningStep.Completed;
        await ReadCatalogAsync();
    }

    // Step 1, or the lease on a creation or an adoption that stopped; null for
    // a tenant that is ready.
    private Task<TenantLease<TAccount>?> EnterAsync(
        string tenantId,
        short? index,
        Progress progress,
        CancellationToken cancellationToken
    ) =>
        store.EnterAsync(
            tenantId,
            index,
            row => IsUnfinished(row, index, progress),
            (context, row, token) =>
                audit.AppendAsync(
                    context,
                    row,
                    TenantProvisioningAudit.Created,
                    [
                        TenantProvisioningAudit.State(
                            null,
                            TenantState.Provisioning
                        ),
                        TenantProvisioningAudit.Change(
                            "adopted",
                            null,
                            row.Adopted
                        ),
                    ],
                    token
                ),
            cancellationToken
        );

    private static bool IsUnfinished(
        TenantDatabaseRecord row,
        short? index,
        Progress progress
    )
    {
        progress.Of(row);
        return row.State == TenantState.Retired
                ? throw new TenantProvisioningException(
                    TenantProvisioningException.Retired
                )
            : row.Adopted != index is not null
                ? throw new TenantProvisioningException(
                    TenantProvisioningException.OtherOrigin
                )
            : index is { } chosen && row.Index != chosen
                ? throw new TenantProvisioningException(
                    TenantProvisioningException.IndexInUse
                )
            : row.State == TenantState.Provisioning;
    }

    // Step 2. The connections exist only in memory until they are stored, so
    // the host's code and the write are one step.
    private async Task ConnectAsync(
        TenantLease<TAccount> lease,
        TenantConnections? given
    )
    {
        var target = new TenantTarget(lease.Row.TenantId, lease.Row.Index);
        TenantConnections connections = given
            ?? await lease.RunAsync(token => host.CreateAsync(target, token))
            ?? throw new InvalidOperationException(
                "CreateAsync returned no connections."
            );
        // Before they are stored: the next call then asks the host again.
        RequireRoles(access => connections.Of(access) is not null);
        string?[] values =
        [
            .. Roles.Select(access =>
                connections.Of(access) is { } connection
                    ? Seal(lease.Row, access, connection)
                    : null
            ),
        ];
        await lease.WriteAsync(
            async (context, row, token) =>
            {
                foreach (TenantDatabaseAccess access in Roles)
                {
                    if (values[(int)access] is { } value)
                    {
                        await store.StoreConnectionAsync(
                            context,
                            row.Index,
                            access,
                            value,
                            token
                        );
                    }
                    else
                    {
                        await RemoveConnectionAsync(
                            context,
                            row.Index,
                            access,
                            token
                        );
                    }
                }
                Advance(row, TenantProvisioningStep.Connected);
            }
        );
    }

    // Steps 3 to 5 of a tenant that is created or adopted. Only the row that
    // step 5 recorded is missed: before it, the identity is still to be added.
    private async Task MigrateAsync(
        TenantLease<TAccount> lease,
        TenantUnidentified unidentified,
        Progress progress
    )
    {
        await ExamineAsync(lease, unidentified);
        await RecordAsync(lease, TenantProvisioningStep.Examined);
        progress.Step = TenantProvisioningStep.Examined;
        int version = await RunMigrationAsync(lease);
        await RecordAsync(lease, TenantProvisioningStep.Migrated);
        progress.Step = TenantProvisioningStep.Migrated;
        await IdentifyAsync(
            lease,
            version,
            add: unidentified != TenantUnidentified.Refused
        );
        await RecordAsync(lease, TenantProvisioningStep.Identified);
        progress.Step = TenantProvisioningStep.Identified;
    }

    // The same steps of a ready tenant, whose row keeps its last step. The
    // lease is renewed before each one that changes the database.
    private async Task MigrateReadyAsync(
        string tenantId,
        Progress progress,
        CancellationToken cancellationToken
    )
    {
        await using TenantLease<TAccount>? lease = await store.TakeAsync(
            tenantId,
            row =>
            {
                progress.Index = row.Index;
                return row.State is TenantState.Active or TenantState.Suspended
                    ? true
                    : throw new TenantProvisioningException(
                        TenantProvisioningException.Retired
                    );
            },
            cancellationToken
        );
        await ExamineAsync(lease!, TenantUnidentified.Refused);
        progress.Step = TenantProvisioningStep.Examined;
        await lease!.WriteAsync();
        int version = await RunMigrationAsync(lease);
        progress.Step = TenantProvisioningStep.Migrated;
        await lease.WriteAsync();
        await IdentifyAsync(lease, version, add: false);
        progress.Step = TenantProvisioningStep.Identified;
    }

    private Task ExamineAsync(
        TenantLease<TAccount> lease,
        TenantUnidentified unidentified
    ) =>
        lease.RunAsync(token =>
            owners.ExamineAsync(lease.Row, unidentified, token)
        );

    private Task<int> RunMigrationAsync(TenantLease<TAccount> lease)
    {
        var target = new TenantTarget(lease.Row.TenantId, lease.Row.Index);
        return lease.RunAsync(token => host.MigrateAsync(target, token));
    }

    private Task IdentifyAsync(
        TenantLease<TAccount> lease,
        int version,
        bool add
    ) =>
        lease.RunAsync(token =>
            owners.IdentifyAsync(lease.Row, version, add, token)
        );

    // Step 6. Tasselli uses the connections here for the first time.
    private Task OpenAsync(TenantLease<TAccount> lease) =>
        lease.RunAsync(async token =>
        {
            TenantCredential[] stored = await store.ConnectionsAsync(
                lease.Row.Index,
                token
            );
            RequireRoles(access => stored[(int)access].Sealed is not null);
            foreach (
                TenantDatabaseAccess access in Roles.Where(access =>
                    stored[(int)access].Sealed is not null
                )
            )
            {
                if (
                    await CheckAsync(lease.Row, stored, access, token) is
                    { } fault
                )
                {
                    throw new TenantProvisioningException(fault.ToString());
                }
            }
        });

    private Task<TenantDatabaseFault?> CheckAsync(
        TenantDatabaseRecord row,
        TenantCredential[] credentials,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    ) =>
        databases.ExamineAsync(
            new(
                row.Index,
                row.TenantId,
                row.State,
                row.InstanceId,
                credentials
            ),
            access,
            cancellationToken
        );

    // The write also proves that the lease still holds.
    private static Task RecordAsync(
        TenantLease<TAccount> lease,
        TenantProvisioningStep step
    ) =>
        lease.WriteAsync(
            (_, row, _) =>
            {
                Advance(row, step);
                return Task.CompletedTask;
            }
        );

    // A run that goes on repeats steps that are recorded already: the recorded
    // one never goes down.
    private static void Advance(
        TenantDatabaseRecord row,
        TenantProvisioningStep step
    )
    {
        if (row.Step < step)
        {
            row.Step = step;
        }
    }

    private Task ChangeStateAsync(
        TAccount context,
        TenantDatabaseRecord row,
        TenantState state,
        string code,
        CancellationToken cancellationToken
    )
    {
        TenantState before = row.State;
        row.State = state;
        return audit.AppendAsync(
            context,
            row,
            code,
            [TenantProvisioningAudit.State(before, state)],
            cancellationToken
        );
    }

    // An adoption that is repeated after its end changes nothing, so other
    // connections must not look stored.
    private async Task RequireStoredAsync(
        string tenantId,
        short index,
        TenantConnections given,
        CancellationToken cancellationToken
    )
    {
        TenantCredential[] stored = await store.ConnectionsAsync(
            index,
            cancellationToken
        );
        if (
            Roles.Any(access =>
                (
                    stored[(int)access].Sealed is { } value
                        ? TenantConnectionSeal.Open(
                            protector,
                            tenantId,
                            index,
                            access,
                            value
                        )
                        : null
                ) != given.Of(access)
            )
        )
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.OtherConnections
            );
        }
    }

    private void RequireRoles(Func<TenantDatabaseAccess, bool> has)
    {
        if (!options.Value.RequiredAccess.All(has))
        {
            throw new TenantProvisioningException(
                TenantProvisioningException.ConnectionMissing
            );
        }
    }

    private string Seal(
        TenantDatabaseRecord row,
        TenantDatabaseAccess access,
        string connection
    ) =>
        TenantConnectionSeal.Seal(
            protector,
            row.TenantId,
            row.Index,
            access,
            connection
        );

    private static async Task RemoveConnectionAsync(
        TAccount context,
        short index,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        if (
            await TenantCatalogStore<TAccount>.FindConnectionAsync(
                context,
                index,
                access,
                cancellationToken
            ) is
            { } row
        )
        {
            context.Remove(row);
        }
    }

    private async Task SetStateAsync(
        string tenantId,
        TenantState state,
        string code,
        CancellationToken cancellationToken
    )
    {
        await ChangeAsync(
            tenantId,
            // Only the last step of a creation makes a tenant reachable.
            row =>
                NotRetired(row) && row.State == TenantState.Provisioning
                    ? throw new TenantProvisioningException(
                        TenantProvisioningException.NotReady,
                        "The creation of the tenant has not ended. Go on with it, or retire the tenant."
                    )
                    : row.State != state,
            lease =>
                lease.WriteAsync(
                    (context, row, token) =>
                        ChangeStateAsync(context, row, state, code, token)
                ),
            cancellationToken
        );
        await ReadCatalogAsync();
    }

    private async Task ReplaceAsync(
        TenantLease<TAccount> lease,
        TenantDatabaseAccess access,
        string connection
    )
    {
        string value = Seal(lease.Row, access, connection);
        TenantDatabaseFault? fault = await lease.RunAsync(async token =>
        {
            TenantCredential[] credentials = await store.ConnectionsAsync(
                lease.Row.Index,
                token
            );
            credentials[(int)access] = new(
                credentials[(int)access].Version + 1,
                value
            );
            return await CheckAsync(lease.Row, credentials, access, token);
        });
        // The identity is right when only the schema is behind, and a leaked
        // credential does not wait for a migration.
        if (fault is { } wrong and not TenantDatabaseFault.Schema)
        {
            throw new TenantProvisioningException(
                wrong.ToString(),
                "The new connection was not stored: the check of the tenant database failed ("
                    + wrong
                    + ")."
            );
        }
        await lease.WriteAsync(
            async (context, row, token) =>
            {
                await store.StoreConnectionAsync(
                    context,
                    row.Index,
                    access,
                    value,
                    token
                );
                await audit.AppendAsync(
                    context,
                    row,
                    TenantProvisioningAudit.Replaced,
                    [TenantProvisioningAudit.Role(access)],
                    token
                );
            }
        );
    }

    // The version stays: it is the same connection.
    private Task ResealAsync(TenantLease<TAccount> lease) =>
        lease.WriteAsync(
            async (context, row, token) =>
            {
                int resealed = 0;
                foreach (TenantDatabaseAccess access in Roles)
                {
                    if (
                        await TenantCatalogStore<TAccount>.FindConnectionAsync(
                            context,
                            row.Index,
                            access,
                            token
                        ) is
                        { } stored
                    )
                    {
                        stored.Sealed = Seal(
                            row,
                            access,
                            TenantConnectionSeal.Open(
                                protector,
                                row.TenantId,
                                row.Index,
                                access,
                                stored.Sealed
                            )
                        );
                        stored.UpdatedUtcTicks = store
                            .Time.GetUtcNow()
                            .UtcTicks;
                        resealed++;
                    }
                }
                if (resealed > 0)
                {
                    await audit.AppendAsync(
                        context,
                        row,
                        TenantProvisioningAudit.Resealed,
                        [
                            TenantProvisioningAudit.Change(
                                "resealed",
                                null,
                                resealed
                            ),
                        ],
                        token
                    );
                }
            }
        );

    private static bool NotRetired(TenantDatabaseRecord row) =>
        row.State != TenantState.Retired
            ? true
            : throw new TenantUnknownException();

    // One operation without a result: it holds the tenant while it works.
    private async Task ChangeAsync(
        string tenantId,
        Func<TenantDatabaseRecord, bool> admit,
        Func<TenantLease<TAccount>, Task> work,
        CancellationToken cancellationToken
    )
    {
        RequireValid(tenantId);
        _ = await GuardAsync(
            async () =>
            {
                await using TenantLease<TAccount>? lease =
                    await store.TakeAsync(tenantId, admit, cancellationToken);
                if (lease is not null)
                {
                    await work(lease);
                }
                return true;
            },
            cancellationToken
        );
    }

    // What the caller sees names the type of a foreign error and never holds
    // its message, not even as an inner exception.
    private static async Task<T> GuardAsync<T>(
        Func<Task<T>> work,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await work();
        }
        catch (Exception error)
            when (error
                    is not (
                        TenantProvisioningException
                        or TenantMappingException
                        or TenantAccessException
                        or AuditException
                    )
            )
        {
            cancellationToken.ThrowIfCancellationRequested();
            throw new TenantProvisioningException(error.GetType().Name);
        }
    }

    // Turns the end of a run into its result. A cancellation by the caller and
    // a missing mapping, which is a mistake in the code, still throw.
    private async Task<TenantProvisioningResult> ReportAsync(
        string tenantId,
        Func<Progress, Task> run,
        CancellationToken cancellationToken
    )
    {
        var progress = new Progress();
        string? reason = null;
        try
        {
            await run(progress);
        }
        catch (Exception error) when (error is not TenantMappingException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            reason = ReasonOf(error);
            LogStopped(logger, progress.Index, (int)progress.Step, reason);
        }
        return new(tenantId, (int)progress.Step, reason);
    }

    // This process then knows the change without waiting for the next read. A
    // failure is in the log of the catalog and changes nothing here.
    private async Task ReadCatalogAsync() => _ = await catalog.TryReadAsync();

    // The type and never the message: a provider names the server, the
    // database and the login there.
    private static string ReasonOf(Exception error) =>
        error switch
        {
            TenantProvisioningException own => own.Reason,
            AuditException refused => refused.Code,
            _ => error.GetType().Name,
        };

    private static void RequireValid(string tenantId)
    {
        ArgumentNullException.ThrowIfNull(tenantId);
        if (!TenantIds.IsValid(tenantId))
        {
            throw new ArgumentException(
                "A tenant id has 1 to 128 characters, is not blank and has no control characters.",
                nameof(tenantId)
            );
        }
    }

    private static void RequireDefined(TenantStart start)
    {
        if (!Enum.IsDefined(start))
        {
            throw new ArgumentOutOfRangeException(nameof(start));
        }
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The provisioning of tenant database {Index} stopped after step {Step} ({ErrorType})."
    )]
    private static partial void LogStopped(
        ILogger logger,
        short index,
        int step,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The connections of tenant database {Index} were not protected again ({ErrorType})."
    )]
    private static partial void LogNotResealed(
        ILogger logger,
        short index,
        string errorType
    );

    // How far a run came, also when it throws.
    private sealed class Progress
    {
        public short Index { get; set; }

        public TenantProvisioningStep Step { get; set; }

        public void Of(TenantDatabaseRecord row)
        {
            Index = row.Index;
            Step = row.Step;
        }
    }
}
