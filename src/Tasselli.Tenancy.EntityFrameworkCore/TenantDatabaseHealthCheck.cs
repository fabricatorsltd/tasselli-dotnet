using System.Collections.Concurrent;
using System.Globalization;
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
    /// indexes. accountOnly connects to the account database alone, for a host
    /// with many databases. The tag is "ready" and the timeout 5 seconds unless
    /// you pass others.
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
        return builder.Add(
            new HealthCheckRegistration(
                name,
                services => new TenantDatabaseHealthCheck(
                    services.GetRequiredService<ITenantDatabaseRouter>(),
                    accountOnly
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
    bool accountOnly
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
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        if (context.Registration.Timeout > TimeSpan.Zero)
        {
            deadline.CancelAfter(context.Registration.Timeout * 0.8);
        }
        HealthStatus failure = context.Registration.FailureStatus;
        var tenants = new List<TenantDatabase>();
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
            if (accountOnly)
            {
                return HealthCheckResult.Healthy();
            }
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
        catch (Exception error)
        {
            return new HealthCheckResult(
                failure,
                $"The tenant databases could not be listed ({error.GetType().Name})."
            );
        }
        var unreachable = new ConcurrentDictionary<string, object>();
        await Parallel.ForEachAsync(
            tenants,
            new ParallelOptions { MaxDegreeOfParallelism = Parallelism },
            async (database, _) =>
            {
                if (await FailureAsync(database, deadline.Token) is { } reason)
                {
                    unreachable[Key(database)] = reason;
                }
            }
        );
        return unreachable.IsEmpty
            ? HealthCheckResult.Healthy()
            : HealthCheckResult.Degraded(
                $"Unreachable tenant databases: {unreachable.Count}.",
                data: unreachable
            );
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
            return await ConnectAsync(database, cancellationToken)
                .WaitAsync(cancellationToken);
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
                : error.GetType().Name;
        }
    }
}
