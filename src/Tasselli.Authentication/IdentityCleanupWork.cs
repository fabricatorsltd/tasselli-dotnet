using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

/// <summary>Pace and retention of the background cleanup of expired identity rows.</summary>
public sealed class IdentityCleanupOptions
{
    /// <summary>Time between two runs of an instance, plus a random part of up to a quarter; 1 minute to 1 day, default 15 minutes.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(15);

    /// <summary>How long a one-time intent stays after its expiry, so that a retry of a used link or a late click still gets the right answer; 1 to 365 days, default 1 day.</summary>
    public TimeSpan OneTimeIntentRetention { get; set; } = TimeSpan.FromDays(1);

    internal bool IsValid() =>
        Interval >= TimeSpan.FromMinutes(1)
        && Interval <= TimeSpan.FromDays(1)
        && OneTimeIntentRetention >= TimeSpan.FromDays(1)
        && OneTimeIntentRetention <= TimeSpan.FromDays(365);
}

// A store whose public contract has no purge: the EF stores of the login
// intents and of the action limits.
internal interface IExpiredRowPurge
{
    // Deletes the rows that no caller at now or later can still use.
    Task<int> PurgeExpiredAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}

// One run of the background cleanup, over the stores the host registered.
// Each store gets its own scope and its own context, so one that fails is
// counted and logged and the next one still runs. Two instances that clean at
// once delete each row once; the database decides which.
internal sealed partial class IdentityCleanupWork(
    IServiceScopeFactory scopes,
    IServiceProviderIsService services,
    IOptions<IdentityCleanupOptions> options,
    TimeProvider clock,
    ILogger<IdentityCleanupWork> logger
)
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Failures =
        Telemetry.CreateCounter<long>(
            "tasselli.identity_cleanup.failures",
            description: "Cleanups of one identity store that failed, by store; the next run tries again."
        );

    private static readonly ImmutableArray<Store> Stores =
    [
        new(
            "login_continuations",
            typeof(ILoginContinuationStore),
            (store, now, _, token) =>
                ((ILoginContinuationStore)store).PurgeAsync(now, token)
        ),
        new(
            "one_time_intents",
            typeof(IOneTimeIntentStore),
            (store, now, options, token) =>
                ((IOneTimeIntentStore)store).PurgeAsync(
                    now - options.OneTimeIntentRetention,
                    token
                )
        ),
        new("oidc_login_intents", typeof(IOidcLoginIntentStore), Purge),
        new("external_login_intents", typeof(IExternalLoginIntentStore), Purge),
        new("action_limits", typeof(IActionLimiter), Purge),
    ];

    private readonly HashSet<string> _unsupported = [];

    internal bool HasStore =>
        Stores.Any(store => services.IsService(store.Service));

    // One run at a time: the hosted service awaits each.
    internal async Task CleanOnceAsync(CancellationToken cancellationToken)
    {
        foreach (Store store in Stores)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!services.IsService(store.Service))
            {
                continue;
            }
            try
            {
                AsyncServiceScope scope = scopes.CreateAsyncScope();
                await using (scope.ConfigureAwait(false))
                {
                    Task<int>? purge = store.Purge(
                        scope.ServiceProvider.GetRequiredService(store.Service),
                        clock.GetUtcNow(),
                        options.Value,
                        cancellationToken
                    );
                    if (purge is not null)
                    {
                        await purge.ConfigureAwait(false);
                    }
                    else if (_unsupported.Add(store.Name))
                    {
                        LogUnsupported(logger, store.Name);
                    }
                }
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                Failures.Add(
                    1,
                    new KeyValuePair<string, object?>("store", store.Name)
                );
                // The message may carry connection details; log its type only.
                LogFailed(logger, store.Name, error.GetType().FullName);
            }
        }
    }

    // Null for a store of the host, or a wrapper around a Tasselli one, that
    // has no purge to call.
    private static Task<int>? Purge(
        object store,
        DateTimeOffset now,
        IdentityCleanupOptions options,
        CancellationToken cancellationToken
    ) => (store as IExpiredRowPurge)?.PurgeExpiredAsync(now, cancellationToken);

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The identity cleanup of {Store} failed with {ErrorType}; the next run tries again."
    )]
    private static partial void LogFailed(
        ILogger logger,
        string store,
        string? errorType
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The identity cleanup skips {Store}: the registered store is not the Tasselli one. Purge it yourself."
    )]
    private static partial void LogUnsupported(ILogger logger, string store);

    private sealed record Store(
        string Name,
        Type Service,
        Func<
            object,
            DateTimeOffset,
            IdentityCleanupOptions,
            CancellationToken,
            Task<int>?
        > Purge
    );
}
