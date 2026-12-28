using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Tasselli.Tenancy;

public static class TenantDatabaseHealthRegistration
{
    /// <summary>
    /// Adds one health check that connects to every database of the registered
    /// ITenantDatabaseRouter with the Application role, four at a time. An
    /// unreachable account database gives failureStatus, Unhealthy by default;
    /// any other unreachable database gives Degraded, so one tenant does not
    /// take the instance out of rotation. A database that has not answered
    /// after four fifths of the timeout counts as unreachable. The data names the unreachable
    /// indexes. A database is not started when less than a quarter of that time
    /// is left, and counts as not checked; the next run begins with it.
    /// accountOnly connects to the account
    /// database alone, for a host with many databases. With
    /// AddTasselliTenantDatabases the list is the last one read from the
    /// catalog, and the result is also Degraded while the catalog cannot be
    /// read and failureStatus once the list is older than MaximumStaleness;
    /// the data then names each index with unreachable, timeout, identity,
    /// schema or credential. AddTasselliTenantDatabaseSource does the same
    /// with the list of the host, and names unreachable, timeout or refused,
    /// for an exception of the host's own; a row left out of that list gives
    /// Degraded and left-out. The tag is "ready" and the timeout 5 seconds
    /// unless you pass others.
    /// </summary>
    public static IHealthChecksBuilder AddTasselliDatabases(
        this IHealthChecksBuilder builder,
        string name = "tasselli-databases",
        bool accountOnly = false,
        HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null,
        TimeSpan? timeout = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        // Each run has a check of its own; the registration outlives them.
        var next = new StrongBox<int>();
        return builder.Add(
            new HealthCheckRegistration(
                name,
                services => new TenantDatabaseHealthCheck(
                    services.GetRequiredService<ITenantDatabaseRouter>(),
                    accountOnly,
                    next,
                    services.GetService<TimeProvider>() ?? TimeProvider.System
                ),
                failureStatus,
                tags ?? ["ready"],
                timeout ?? TimeSpan.FromSeconds(5)
            )
        );
    }
}

// Reports error types only: exception messages can carry connection details.
internal sealed class TenantDatabaseHealthCheck(
    ITenantDatabaseRouter router,
    bool accountOnly,
    StrongBox<int> next,
    TimeProvider clock
) : IHealthCheck
{
    private const int Parallelism = 4;

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default
    )
    {
        // Ends before the timeout of the registration, which would discard the
        // answers already received and report a slow tenant as a failure.
        TimeSpan limit = Timeout.InfiniteTimeSpan;
        // Later than this a database would get too little time to answer.
        TimeSpan lastStart = TimeSpan.MaxValue;
        if (context.Registration.Timeout > TimeSpan.Zero)
        {
            limit = context.Registration.Timeout * 0.8;
            lastStart = limit * 0.75;
        }
        long started = clock.GetTimestamp();
        using var budget = new CancellationTokenSource(limit, clock);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            budget.Token
        );
        HealthStatus failure = context.Registration.FailureStatus;
        var tenants = new List<TenantDatabase>();
        TenantListState list;
        IReadOnlyList<TenantDatabase> leftOut;
        try
        {
            TenantDatabase account = router.AccountDatabase;
            if (await FailureAsync(account, deadline.Token) is { } reason)
            {
                return new HealthCheckResult(
                    failure,
                    "The account database is unreachable.",
                    data: new Dictionary<string, object>
                    {
                        [Key(account)] = reason,
                    }
                );
            }
            if (!accountOnly)
            {
                TenantDatabaseSnapshot snapshot = await router.SnapshotAsync(
                    deadline.Token
                );
                foreach (TenantDatabase database in snapshot.Databases)
                {
                    if (database.Index != account.Index)
                    {
                        tenants.Add(database);
                    }
                }
            }
            list = router.ListState;
            leftOut = router.LeftOut;
        }
        catch (Exception error)
        {
            return new HealthCheckResult(
                failure,
                $"The tenant databases could not be listed ({error.GetType().Name})."
            );
        }
        if (list == TenantListState.TooOld)
        {
            return new HealthCheckResult(
                failure,
                "The list of tenants could not be read for too long."
            );
        }
        var unreachable = new ConcurrentDictionary<string, object>();
        int notChecked = 0;
        // A run goes on after the databases that the last one started, so with
        // too many of them each one gets its turn.
        int first =
            tenants.Count == 0
                ? 0
                : Volatile.Read(ref next.Value) % tenants.Count;
        await Parallel.ForEachAsync(
            tenants.Skip(first).Concat(tenants.Take(first)),
            new ParallelOptions { MaxDegreeOfParallelism = Parallelism },
            async (database, _) =>
            {
                if (
                    deadline.IsCancellationRequested
                    || clock.GetElapsedTime(started) >= lastStart
                )
                {
                    Interlocked.Increment(ref notChecked);
                }
                else if (
                    await FailureAsync(database, deadline.Token) is { } reason
                )
                {
                    unreachable[Key(database)] = reason;
                }
            }
        );
        // Not added to what is there: runs at the same time began at one place.
        Volatile.Write(ref next.Value, first + tenants.Count - notChecked);
        return Result(list, leftOut, unreachable, notChecked);
    }

    private static HealthCheckResult Result(
        TenantListState list,
        IReadOnlyList<TenantDatabase> leftOut,
        ConcurrentDictionary<string, object> unreachable,
        int notChecked
    )
    {
        var data = new Dictionary<string, object>(unreachable);
        var found = new List<string>(4);
        if (leftOut.Count > 0)
        {
            data["catalog"] = "incomplete";
            foreach (TenantDatabase database in leftOut)
            {
                if (database.Index != TenantDatabase.Unplaced)
                {
                    data[Key(database)] = "left-out";
                }
            }
            found.Add("The list of tenants has rows that break a rule.");
        }
        if (list == TenantListState.Unread)
        {
            data["catalog"] = "unread";
            found.Add("The list of tenants could not be read.");
        }
        if (!unreachable.IsEmpty)
        {
            found.Add($"Unreachable tenant databases: {unreachable.Count}.");
        }
        // Not a fault of a database: alone it does not degrade.
        if (notChecked > 0)
        {
            data["not-checked"] = notChecked;
            found.Add($"Tenant databases not checked: {notChecked}.");
        }
        string? description = found.Count > 0 ? string.Join(' ', found) : null;
        return
            list == TenantListState.Unread
            || leftOut.Count > 0
            || !unreachable.IsEmpty
            ? HealthCheckResult.Degraded(description, data: data)
            : HealthCheckResult.Healthy(description, data);
    }

    private static string Key(TenantDatabase database) =>
        "database:" + database.Index.ToString(CultureInfo.InvariantCulture);

    private async Task<string?> FailureAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        try
        {
            // Some drivers finish a connection attempt before they cancel it.
            string? reason = await ConnectAsync(database, cancellationToken)
                .WaitAsync(cancellationToken);
            return reason is "" ? null : reason;
        }
        catch (OperationCanceledException)
        {
            return "timeout";
        }
    }

    private async Task<string?> ConnectAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            await using DbContext context = await router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            return await context.Database.CanConnectAsync(cancellationToken)
                ? null
                : "unreachable";
        }
        catch (Exception error)
        {
            return cancellationToken.IsCancellationRequested
                ? "timeout"
                : router.FaultOf(database, TenantDatabaseAccess.Application)
                    ?? error.GetType().Name;
        }
    }
}
