using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

/// <summary>A request of a valid session that the access policy refused under EvaluateEveryRequest. It carries no token, cookie, address or request path.</summary>
/// <param name="Subject">The subject of the session; the target in an impersonation.</param>
/// <param name="SessionId">The session, which is still valid: the refusal revoked nothing.</param>
/// <param name="Decision">The decision: outcome, reason, rule and zone, or Unavailable when the policy could not be read.</param>
/// <param name="Code">Authentication.AccessDenied, or Authentication.AccessPolicyUnavailable when the policy could not be read.</param>
/// <param name="Status">403 for a refusal and 503 for an unavailable policy: what the session check answers. An endpoint that allows anonymous callers can still answer something else.</param>
/// <param name="OccurredAt">When the request was refused.</param>
public sealed record RequestRefusal(
    AuthenticationSubject Subject,
    Guid SessionId,
    AccessDecision Decision,
    string Code,
    int Status,
    DateTimeOffset OccurredAt
)
{
    /// <summary>The staff subject of an impersonation session; null otherwise.</summary>
    public AuthenticationSubject? Actor { get; init; }

    /// <summary>The display name of the matched endpoint; null when no route matched or authentication ran before routing.</summary>
    public string? Endpoint { get; init; }

    /// <summary>The route pattern of the matched endpoint, such as /orders/{id}, never the path of the request; null without a route.</summary>
    public string? RoutePattern { get; init; }

    /// <summary>The refusals this call stands for: 1, plus the ones of the same session, endpoint, code and reason that were held back in the hour before.</summary>
    public long Count { get; init; } = 1;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[request refusal]";
}

/// <summary>
/// Told about the requests of a valid session that the access policy refuses
/// under EvaluateEveryRequest, so a host can raise its own security event.
/// Each node calls it at the first refusal of a session, endpoint, code and
/// reason in a clock hour and holds the others back; the next call for them
/// carries their number when it falls in the following hour. A second address
/// that uses the same session on the same endpoint in that hour only raises
/// the Count of the next call: an observer that reads the address sees the one
/// of the first refusal only. It runs before the answer is sent, awaited for
/// at most 2 seconds, and never changes the answer. At most 64 calls of an
/// observer run at once, counting the ones no longer awaited; a refusal past
/// them is not reported, and the next one tries again. An exception or a
/// timeout is logged by type and not tried again. Each of these is counted on
/// tasselli.access.refusal_observer.errors. Register it as a singleton, or
/// start fails; it is never called while EvaluateEveryRequest is off.
/// </summary>
public interface IRequestRefusalObserver
{
    /// <summary>Receives one refusal. Do not block the thread: await asynchronous calls and pass them the token, which is cancelled after 2 seconds, not when the client disconnects.</summary>
    Task OnRequestRefusedAsync(
        RequestRefusal refusal,
        CancellationToken cancellationToken
    );
}

// Hands the refusals of the check of each request to the observers. Each
// observer has its own keys and calls, so one that hangs costs the others no
// refusal.
internal sealed class RequestRefusalReporter
{
    internal const int MaximumKeys = 100_000;
    internal const int MaximumUnavailableKeys = 10_000;
    internal const int MaximumCalls = 64;
    internal static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    private readonly Observed[] _observers;

    internal RequestRefusalReporter(
        IRequestRefusalObserver[] observers,
        Action<string, Exception>? onError = null,
        int maximumKeys = MaximumKeys,
        int maximumUnavailableKeys = MaximumUnavailableKeys
    )
    {
        ArgumentNullException.ThrowIfNull(observers);
        _observers =
        [
            .. observers.Select(observer => new Observed(
                observer,
                onError,
                maximumKeys,
                maximumUnavailableKeys
            )),
        ];
    }

    // The observers run side by side, so a slow one costs the request one
    // limit whatever their number.
    internal Task ReportAsync(RequestRefusal refusal)
    {
        ArgumentNullException.ThrowIfNull(refusal);
        return Task.WhenAll(
            _observers.Select(observer => observer.ReportAsync(refusal))
        );
    }

    // Calls one observer at most once per session, endpoint, code and reason
    // in a clock hour on this node, so a client that polls does not flood it.
    // Bounded: at most MaximumKeys refused keys and MaximumUnavailableKeys
    // unavailable ones in an hour, so an outage of the policy leaves the
    // refusals their room, and the hour before is kept for its counts. A
    // refusal past a bound is not reported and is counted on
    // tasselli.access.refusal_observer.errors. A clock that moves back reopens
    // no hour.
    //
    // Nothing the observer does reaches the request: it starts on a thread of
    // its own, so one that blocks it takes none from the pool and is left
    // behind as one that never completes, and every exception ends here. A
    // call that is left behind keeps its place among the MaximumCalls until it
    // ends. A failed call keeps its key, or a broken observer would delay and
    // log every poll.
    private sealed class Observed(
        IRequestRefusalObserver observer,
        Action<string, Exception>? onError,
        int maximumKeys,
        int maximumUnavailableKeys
    )
    {
        private readonly Lock _gate = new();
        private Dictionary<Key, long> _held = [];
        private Dictionary<Key, long> _before = [];
        private long _hour = -1;
        private int _unavailable;
        private int _calls;

        internal async Task ReportAsync(RequestRefusal refusal)
        {
            long count = Take(refusal);
            if (count == 0)
            {
                return;
            }
            Task call = RunAsync(refusal with { Count = count });
            try
            {
                await call.WaitAsync(Timeout);
            }
            catch (TimeoutException error)
            {
                // Its late failure is nobody's: without this it would reach
                // TaskScheduler.UnobservedTaskException with its text.
                _ = call.ContinueWith(
                    static late => _ = late.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default
                );
                Failed("timeout", error);
            }
            catch (Exception error)
            {
                Failed("failed", error);
            }
        }

        // How many refusals the call stands for; 0 when there is none. A key
        // is marked only with a place for its call, or a refusal skipped as
        // busy would stay silent for the hour.
        private long Take(RequestRefusal refusal)
        {
            long hour = refusal.OccurredAt.UtcTicks / TimeSpan.TicksPerHour;
            bool unavailable = refusal.Decision.Unavailable;
            var key = new Key(
                refusal.SessionId,
                refusal.Endpoint,
                refusal.RoutePattern,
                refusal.Status,
                refusal.Decision.Reason
            );
            string skipped;
            lock (_gate)
            {
                if (hour > _hour)
                {
                    _before = hour == _hour + 1 ? _held : [];
                    _held = [];
                    _unavailable = 0;
                    _hour = hour;
                }
                if (_held.TryGetValue(key, out long held))
                {
                    _held[key] = held + 1;
                    return 0;
                }
                bool full = unavailable
                    ? _unavailable >= maximumUnavailableKeys
                    : _held.Count - _unavailable >= maximumKeys;
                if (!full && _calls < MaximumCalls)
                {
                    _held[key] = 0;
                    _unavailable += unavailable ? 1 : 0;
                    _calls++;
                    return 1 + _before.GetValueOrDefault(key);
                }
                skipped = full ? "keys" : "busy";
            }
            AccessTelemetry.RefusalObserverError(skipped);
            return 0;
        }

        // The limit lives as long as the call, which can outlast the wait
        // above, and is not the token of the request: a client that
        // disconnects must not cancel the report of its own refusal.
        private async Task RunAsync(RequestRefusal refusal)
        {
            using var limit = new CancellationTokenSource(Timeout);
            try
            {
                await Task
                    .Factory.StartNew(
                        async () =>
                            await observer.OnRequestRefusedAsync(
                                refusal,
                                limit.Token
                            ),
                        CancellationToken.None,
                        TaskCreationOptions.LongRunning
                            | TaskCreationOptions.DenyChildAttach,
                        TaskScheduler.Default
                    )
                    .Unwrap();
            }
            catch (OperationCanceledException error)
                when (limit.IsCancellationRequested)
            {
                throw new TimeoutException(null, error);
            }
            finally
            {
                lock (_gate)
                {
                    _calls--;
                }
            }
        }

        private void Failed(string reason, Exception error)
        {
            AccessTelemetry.RefusalObserverError(reason);
            onError?.Invoke(observer.GetType().Name, error);
        }
    }

    private readonly record struct Key(
        Guid SessionId,
        string? Endpoint,
        string? RoutePattern,
        int Status,
        AccessReason Reason
    );
}
