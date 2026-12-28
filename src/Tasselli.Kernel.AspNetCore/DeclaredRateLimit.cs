using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Tasselli.Kernel.AspNetCore;

// RequireRateLimiting for the routes of Tasselli: it only declares a policy,
// and UseRateLimiter of the host applies it. A route served without it logs a
// warning, once per policy.
internal static partial class DeclaredRateLimit
{
    internal const string LoggerName = "Tasselli.RateLimiting";

    // One set of watches per host.
    private static readonly ConditionalWeakTable<
        IMeterFactory,
        ConcurrentDictionary<string, RateLimiterWatch>
    > Hosts = [];

    internal static TBuilder RequireDeclaredRateLimit<TBuilder>(
        this TBuilder builder,
        string policy
    )
        where TBuilder : IEndpointConventionBuilder
    {
        builder.RequireRateLimiting(policy);
        builder.Finally(endpoint =>
        {
            if (endpoint.RequestDelegate is { } served)
            {
                endpoint.RequestDelegate = http =>
                {
                    Observe(http);
                    return served(http);
                };
            }
        });
        return builder;
    }

    // The policy in force can be another one than the declared: the host may
    // have replaced it, or switched the limit off.
    private static void Observe(HttpContext http)
    {
        EndpointMetadataCollection? metadata = http.GetEndpoint()?.Metadata;
        if (
            metadata?.GetMetadata<DisableRateLimitingAttribute>() is not null
            || metadata?.GetMetadata<EnableRateLimitingAttribute>()?.PolicyName
                is not { } policy
            || http.RequestServices.GetService<IMeterFactory>()
                is not { } meters
        )
        {
            return;
        }
        RateLimiterWatch watch = Hosts
            .GetOrCreateValue(meters)
            .GetOrAdd(policy, static name => new(name));
        if (
            watch.FindsNone(
                meters,
                http.RequestServices.GetService<TimeProvider>()
                    ?? TimeProvider.System
            )
        )
        {
            LogMissing(
                http.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger(LoggerName),
                policy,
                http.GetEndpoint()?.DisplayName
            );
        }
    }

    [LoggerMessage(
        EventId = 1,
        Level = LogLevel.Warning,
        Message = "The rate limiting policy {Policy} is not applied: {Endpoint} was served without the rate limiter. Call UseRateLimiter after UseRouting."
    )]
    private static partial void LogMissing(
        ILogger logger,
        string policy,
        string? endpoint
    );
}

// Whether the rate limiter runs before the routes of one policy. ASP.NET Core
// leaves no mark on the request, but the middleware creates its instruments
// when it is built and counts the lease of a request before it passes it on.
// The listener lives from the first request to the first counted one.
internal sealed class RateLimiterWatch(string policy) : IDisposable
{
    // A request already past the limiter when the listener started was not
    // counted: only a later one tells that no limiter is there.
    internal static readonly TimeSpan Settling = TimeSpan.FromMinutes(1);

    private const string MeterName = "Microsoft.AspNetCore.RateLimiting";
    private const string Leases =
        "aspnetcore.rate_limiting.active_request_leases";
    private const string PolicyTag = "aspnetcore.rate_limiting.policy";

    // Set in the middleware, so it reaches the rest of that request only.
    private static readonly AsyncLocal<string?> Counted = new();

    private readonly Lock _gate = new();
    private MeterListener? _listener;
    private long _started;
    private volatile bool _done;

    // True once, when the limiter is missing.
    internal bool FindsNone(IMeterFactory meters, TimeProvider clock)
    {
        if (_done)
        {
            return false;
        }
        lock (_gate)
        {
            if (_done)
            {
                return false;
            }
            bool missing;
            // A host without metrics gives nothing to tell it by.
            if (
                AppContext.TryGetSwitch(
                    "System.Diagnostics.Metrics.Meter.IsSupported",
                    out bool metrics
                ) && !metrics
            )
            {
                _done = true;
                return false;
            }
            if (_listener is null)
            {
                missing = !Listen(meters);
                _started = clock.GetTimestamp();
                if (!missing)
                {
                    return false;
                }
            }
            else
            {
                missing = Counted.Value != policy;
                if (missing && clock.GetElapsedTime(_started) < Settling)
                {
                    return false;
                }
            }
            _done = true;
            _listener?.Dispose();
            _listener = null;
            return missing;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _done = true;
            _listener?.Dispose();
            _listener = null;
        }
    }

    private bool Listen(IMeterFactory meters)
    {
        bool found = false;
        IMeterFactory? host = meters;
        _listener = new MeterListener
        {
            InstrumentPublished = (instrument, listener) =>
            {
                // The factory of the host is the scope of its meters.
                if (
                    host is not null
                    && instrument.Meter.Name == MeterName
                    && instrument.Name == Leases
                    && ReferenceEquals(instrument.Meter.Scope, host)
                )
                {
                    found = true;
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        _listener.SetMeasurementEventCallback<long>(
            static (_, change, tags, _) =>
            {
                if (change <= 0)
                {
                    return;
                }
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    if (tag.Key == PolicyTag)
                    {
                        Counted.Value = tag.Value as string;
                    }
                }
            }
        );
        _listener.Start();
        // A started listener lives until its disposal: it must not keep the
        // services of a host that stopped before that.
        host = null;
        return found;
    }
}
