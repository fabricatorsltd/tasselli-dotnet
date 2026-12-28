using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.SignalR;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Realtime.SignalR;

internal enum SessionCheck
{
    Live,
    Ended,

    // The check itself failed (a store outage); the connection is kept.
    Unknown,
}

// Authenticates a registered connection again through the session scheme,
// on a fresh request that carries the handshake's credentials.
internal sealed partial class RealtimeSessionChecks(
    IServiceScopeFactory scopes,
    IOptions<TasselliRealtimeOptions> options,
    TimeProvider clock
)
{
    // A connection this close to its access expiry is left to the hub's
    // expiry close, which lets the client reconnect; failing it here would
    // stop the client instead.
    internal static readonly TimeSpan ExpiryMargin = TimeSpan.FromSeconds(5);

    // The checks run code of the host: one that hangs must not stop the sweep
    // for the other connections.
    private static readonly TimeSpan LongestCheck = TimeSpan.FromSeconds(10);

    private static readonly Meter Telemetry = new("Tasselli.Realtime");

    private static readonly Counter<long> Failures =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.reauthentication_failures",
            description: "Hub connections aborted because their session or API key no longer authenticates."
        );

    private static readonly Counter<long> Errors =
        Telemetry.CreateCounter<long>(
            "tasselli.realtime.reauthentication_errors",
            description: "Connection checks that threw; the connection was kept."
        );

    internal bool NearExpiry(RealtimeConnection connection) =>
        connection.ExpiresAt is { } expires
        && expires <= clock.GetUtcNow() + ExpiryMargin;

    internal async Task<SessionCheck> CheckAsync(
        RealtimeConnection connection,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity = RealtimeActivities.Source.StartActivity(
            RealtimeActivities.Check
        );
        SessionCheck check = await CheckCoreAsync(
            connection,
            activity,
            cancellationToken
        );
        activity?.SetTag(
            "tasselli.realtime.outcome",
            RealtimeActivities.Name(check)
        );
        return check;
    }

    internal async Task SweepOneAsync(
        RealtimeConnectionRegistry registry,
        RealtimeConnection connection,
        CancellationToken cancellationToken
    )
    {
        if (!registry.Contains(connection) || NearExpiry(connection))
        {
            return;
        }
        if (
            await WithinLimitAsync(
                token => CheckAsync(connection, token),
                cancellationToken
            ) == SessionCheck.Ended
        )
        {
            Failures.Add(1);
            RealtimeConnectionRegistry.Abort(connection);
        }
    }

    // A hub mapped without the expiry close keeps a connection past its
    // expiry, so only the moments around it are left to that close.
    internal async Task SweepOneAsync(
        RealtimeCredentialConnections credentials,
        RealtimeCredentialConnection connection,
        CancellationToken cancellationToken
    )
    {
        if (
            !credentials.Contains(connection)
            || connection.ExpiresAt is { } expires
                && (expires - clock.GetUtcNow()).Duration() <= ExpiryMargin
        )
        {
            return;
        }
        if (
            await WithinLimitAsync(
                token => CheckAsync(connection, token),
                cancellationToken
            ) == SessionCheck.Ended
        )
        {
            Failures.Add(1);
            RealtimeConnectionRegistry.Abort(connection);
        }
    }

    private async Task<SessionCheck> WithinLimitAsync(
        Func<CancellationToken, Task<SessionCheck>> check,
        CancellationToken cancellationToken
    )
    {
        using var limited = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken
        );
        limited.CancelAfter(
            options.Value.ReauthenticationInterval is { } interval
            && interval < LongestCheck
                ? interval
                : LongestCheck
        );
        try
        {
            return await check(limited.Token).WaitAsync(limited.Token);
        }
        catch (OperationCanceledException)
            when (!cancellationToken.IsCancellationRequested)
        {
            Errors.Add(1);
            return SessionCheck.Unknown;
        }
    }

    private async Task<SessionCheck> CheckAsync(
        RealtimeCredentialConnection connection,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity = RealtimeActivities.Source.StartActivity(
            RealtimeActivities.Check
        );
        SessionCheck check = await CheckCredentialAsync(
            connection,
            activity,
            cancellationToken
        );
        activity?.SetTag(
            "tasselli.realtime.outcome",
            RealtimeActivities.Name(check)
        );
        return check;
    }

    private async Task<SessionCheck> CheckCredentialAsync(
        RealtimeCredentialConnection connection,
        Activity? activity,
        CancellationToken cancellationToken
    )
    {
        try
        {
            bool unknown = false;
            foreach (string scheme in connection.Schemes)
            {
                await using AsyncServiceScope scope = scopes.CreateAsyncScope();
                DefaultHttpContext request = connection.Request(
                    scope.ServiceProvider
                );
                request.RequestAborted = cancellationToken;
                AuthenticateResult result = await scope
                    .ServiceProvider.GetRequiredService<IAuthenticationService>()
                    .AuthenticateAsync(request, scheme);
                if (result.None)
                {
                    // The host could not check the key: nothing is known
                    // against it.
                    unknown = true;
                }
                else if (!result.Succeeded)
                {
                    return SessionCheck.Ended;
                }
            }
            if (unknown)
            {
                Errors.Add(1);
            }
            return unknown ? SessionCheck.Unknown : SessionCheck.Live;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            RealtimeActivities.Fail(activity, error);
            Errors.Add(1);
            return SessionCheck.Unknown;
        }
    }

    private async Task<SessionCheck> CheckCoreAsync(
        RealtimeConnection connection,
        Activity? activity,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await using AsyncServiceScope scope = scopes.CreateAsyncScope();
            DefaultHttpContext request = connection.Request(
                scope.ServiceProvider
            );
            request.RequestAborted = cancellationToken;
            request.Features.Set(
                new SessionReauthenticationFeature(
                    options.Value.ReauthenticationMode
                        == RealtimeReauthenticationMode.StoreOnly
                )
            );
            AuthenticateResult result = await scope
                .ServiceProvider.GetRequiredService<IAuthenticationService>()
                .AuthenticateAsync(request, RealtimeConnection.SessionScheme);
            if (
                !result.Succeeded || !connection.Authenticates(result.Principal)
            )
            {
                return SessionCheck.Ended;
            }
            connection.ExpiresAt ??= result.Properties?.ExpiresUtc;
            return SessionCheck.Live;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception error)
        {
            RealtimeActivities.Fail(activity, error);
            Errors.Add(1);
            return SessionCheck.Unknown;
        }
    }
}

// Registers each Tasselli session connection before the hub sees it, then
// checks the tombstones, so an end that lands between the two is never
// missed. A connection of an API key registers for the periodic check only.
internal sealed class RealtimeSessionFilter(
    RealtimeConnectionRegistry registry,
    RealtimeCredentialConnections credentials,
    RealtimeSessionChecks checks
) : IHubFilter
{
    internal const string RevokedCode = "Authentication.SessionRevoked";

    public async Task OnConnectedAsync(
        HubLifetimeContext context,
        Func<HubLifetimeContext, Task> next
    )
    {
        if (
            RealtimeCredentialConnection.From(context.Context) is { } credential
        )
        {
            credentials.Add(credential);
        }
        try
        {
            await ConnectAsync(context, next);
        }
        catch
        {
            credentials.Remove(context.Context.ConnectionId);
            throw;
        }
    }

    public async Task OnDisconnectedAsync(
        HubLifetimeContext context,
        Exception? exception,
        Func<HubLifetimeContext, Exception?, Task> next
    )
    {
        credentials.Remove(context.Context.ConnectionId);
        registry.Remove(context.Context.ConnectionId);
        await next(context, exception);
    }

    private async Task ConnectAsync(
        HubLifetimeContext context,
        Func<HubLifetimeContext, Task> next
    )
    {
        var connection = RealtimeConnection.From(context.Context);
        if (connection is null)
        {
            await next(context);
            return;
        }
        // Registration and the session check only: the hub's own connect
        // handler runs after the span ends.
        Activity? activity = RealtimeActivities.Source.StartActivity(
            RealtimeActivities.Connect
        );
        try
        {
            RegistrationOutcome outcome = registry.Register(connection);
            activity?.SetTag(
                "tasselli.realtime.registration",
                RealtimeActivities.Name(outcome)
            );
            if (outcome == RegistrationOutcome.LimitReached)
            {
                // Unnamed close: the client may retry, and finds a place once
                // another connection has closed.
                throw new InvalidOperationException(
                    "The session or its person has too many connections."
                );
            }
            if (
                outcome
                is RegistrationOutcome.Recheck
                    or RegistrationOutcome.RecheckRaised
            )
            {
                outcome = await checks.CheckAsync(
                    connection,
                    context.Context.ConnectionAborted
                ) switch
                {
                    SessionCheck.Live => RegistrationOutcome.Admitted,
                    // Old credentials of a raised session: an unnamed close,
                    // so the client renews and reconnects instead of stopping.
                    SessionCheck.Ended
                        when outcome == RegistrationOutcome.RecheckRaised =>
                        throw new InvalidOperationException(
                            "The session was raised; its earlier credentials ended."
                        ),
                    SessionCheck.Ended => RegistrationOutcome.Revoked,
                    // Unnamed close: the client may retry after a check that
                    // could not run.
                    _ => throw new InvalidOperationException(
                        "The session could not be checked."
                    ),
                };
            }
            activity?.SetTag(
                "tasselli.realtime.outcome",
                RealtimeActivities.Name(outcome)
            );
            if (outcome == RegistrationOutcome.Revoked)
            {
                activity?.Dispose();
                activity = null;
                // The one place SignalR sends a named close: an exception
                // from OnConnectedAsync reaches the client as the close error.
                throw new HubException(RevokedCode);
            }
            activity?.Dispose();
            activity = null;
            await next(context);
        }
        catch (Exception error) when (RealtimeActivities.Fail(activity, error))
        {
            throw;
        }
        catch
        {
            registry.Remove(connection);
            throw;
        }
        finally
        {
            activity?.Dispose();
        }
    }
}

// The periodic re-authentication: one sweep per process, every registered
// connection once per interval, spread across it in slices. A connection keeps
// its slice, so one interval passes between two of its checks, and more only when
// checks are slow.
internal sealed partial class RealtimeSessionSweep(
    RealtimeConnectionRegistry registry,
    RealtimeCredentialConnections credentials,
    RealtimeSessionChecks checks,
    IEnumerable<ISessionEndChannel> channels,
    IOptions<TasselliRealtimeOptions> options,
    ILogger<RealtimeSessionSweep> logger
) : BackgroundService
{
    private const int Slices = 20;
    private const int Parallelism = 8;

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        TasselliRealtimeOptions settings = options.Value;
        if (!settings.IsValid())
        {
            throw new OptionsValidationException(
                nameof(TasselliRealtimeOptions),
                typeof(TasselliRealtimeOptions),
                ["Invalid realtime configuration."]
            );
        }
        // A cleanup channel removes stored data and closes no connection, so
        // it never stands in for a channel that reaches every hub process.
        if (
            channels.All(channel =>
                channel is LocalSessionEndChannel or ISessionEndCleanup
            )
        )
        {
            if (settings.RequireDistributedChannel)
            {
                throw new InvalidOperationException(
                    "RequireDistributedChannel is set and only the in-process LocalSessionEndChannel is registered; register an ISessionEndChannel that reaches every hub process."
                );
            }
            LocalOnly(logger);
        }
        return settings.ReauthenticationInterval is null
            ? Task.CompletedTask
            : base.StartAsync(cancellationToken);
    }

    // The hash of a string has a random seed in each process.
    internal static int SliceOf(string connectionId) =>
        (int)(
            (uint)string.GetHashCode(connectionId, StringComparison.Ordinal)
            % Slices
        );

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        TimeSpan slice = options.Value.ReauthenticationInterval!.Value / Slices;
        while (!stoppingToken.IsCancellationRequested)
        {
            for (int index = 0; index < Slices; index++)
            {
                long started = Environment.TickCount64;
                Func<CancellationToken, Task>[] connections =
                [
                    .. registry
                        .Snapshot()
                        .Where(value => SliceOf(value.ConnectionId) == index)
                        .Select(value =>
                            (Func<CancellationToken, Task>)(
                                token =>
                                    checks.SweepOneAsync(registry, value, token)
                            )
                        ),
                    .. credentials
                        .Snapshot()
                        .Where(value => SliceOf(value.ConnectionId) == index)
                        .Select(value =>
                            (Func<CancellationToken, Task>)(
                                token =>
                                    checks.SweepOneAsync(
                                        credentials,
                                        value,
                                        token
                                    )
                            )
                        ),
                ];
                try
                {
                    // An empty slice still takes its share of the interval.
                    if (connections.Length > 0)
                    {
                        await Parallel.ForEachAsync(
                            connections,
                            new ParallelOptions
                            {
                                MaxDegreeOfParallelism = Parallelism,
                                CancellationToken = stoppingToken,
                            },
                            (check, token) => new ValueTask(check(token))
                        );
                    }
                    TimeSpan left =
                        slice
                        - TimeSpan.FromMilliseconds(
                            Environment.TickCount64 - started
                        );
                    if (left > TimeSpan.Zero)
                    {
                        await Task.Delay(left, stoppingToken);
                    }
                }
                catch (OperationCanceledException)
                    when (stoppingToken.IsCancellationRequested)
                {
                    return;
                }
            }
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "Only the in-process session end channel is registered: revocations made in another process close hub connections here only at the periodic re-authentication. Register a distributed ISessionEndChannel, or set RequireDistributedChannel to fail the start."
    )]
    private static partial void LocalOnly(ILogger logger);
}
