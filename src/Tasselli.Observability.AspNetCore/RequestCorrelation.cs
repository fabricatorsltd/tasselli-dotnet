using System.Collections;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using OpenTelemetry.Context.Propagation;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Observability.AspNetCore;

/// <summary>Which callers may continue their incoming W3C trace context.</summary>
public enum TraceContextTrust
{
    /// <summary>Every request starts a new root trace. This is the default.</summary>
    None = 0,

    /// <summary>Only a TCP peer in TrustedNetworks or a caller presenting TrustedClientSecret continues its trace.</summary>
    Trusted = 1,

    /// <summary>Every caller continues its trace, as plain ASP.NET Core does.</summary>
    Any = 2,
}

/// <summary>Trust policy for incoming traceparent, tracestate and baggage headers.</summary>
public sealed class RequestCorrelationOptions
{
    /// <summary>Defaults to None: an untrusted caller must not join, sample or tag our traces.</summary>
    public TraceContextTrust IncomingTraceContext { get; set; }

    /// <summary>
    /// CIDR networks such as 10.0.4.0/24, matched against the TCP peer before any forwarding middleware runs.
    /// Used only in Trusted mode; a /0 network is rejected.
    /// </summary>
    public string[] TrustedNetworks { get; set; } = [];

    /// <summary>Optional shared secret, 32 to 4096 characters, that authenticates a trusted caller in Trusted mode.</summary>
    public string? TrustedClientSecret { get; set; }

    /// <summary>
    /// Header carrying TrustedClientSecret. Removed from every request once read; X-Bff-Secret is rejected
    /// because UseBffClientIp needs it. Must also differ from a renamed BffClientIpOptions.SecretHeaderName.
    /// </summary>
    public string TrustedClientSecretHeaderName { get; set; } =
        "X-Tasselli-Trace-Secret";

    /// <summary>Links a dropped well-formed parent to the new root span and tags it; off by default.</summary>
    public bool RecordUntrustedParent { get; set; }
}

/// <summary>Registration of request correlation and the incoming trace-context trust policy.</summary>
public static class RequestCorrelation
{
    /// <summary>Span tag set to true on a new root span whose untrusted parent was dropped.</summary>
    public const string UntrustedParentTag = "tasselli.trace.untrusted_parent";

    /// <summary>
    /// Replaces the ASP.NET Core hosting propagator with the trust policy, stamps X-Tasselli-TraceId on every
    /// response and opens a TraceId log scope for each request. AddTasselliHttpDiagnostics calls this with
    /// defaults; call it again to configure the policy.
    /// </summary>
    public static IServiceCollection AddTasselliRequestCorrelation(
        this IServiceCollection services,
        Action<RequestCorrelationOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (configure is not null)
        {
            services.Configure(configure);
        }
        if (
            services.Any(item => item.ServiceType == typeof(TraceContextPolicy))
        )
        {
            return services;
        }
        services.AddOptions<RequestCorrelationOptions>();
        services.AddHttpContextAccessor();
        services.AddSingleton(provider =>
            TraceContextPolicy.Create(
                provider
                    .GetRequiredService<IOptions<RequestCorrelationOptions>>()
                    .Value
            )
        );
        services.Replace(
            ServiceDescriptor.Singleton<DistributedContextPropagator>(
                provider => new TrustedTraceContextPropagator(
                    provider.GetRequiredService<TraceContextPolicy>(),
                    provider.GetRequiredService<IHttpContextAccessor>(),
                    DistributedContextPropagator.Current
                )
            )
        );
        services.AddSingleton<IStartupFilter, CorrelationStartupFilter>();
        return services;
    }
}

internal sealed record TraceContextDecision(
    bool Accepted,
    string? TraceParent,
    string? TraceState,
    ActivityContext DroppedParent
);

internal sealed class TraceContextPolicy
{
    private const int MaxTraceStateLength = 512;
    private static readonly string[] UntrustedHeaders =
    [
        "traceparent",
        "tracestate",
        "baggage",
        "Correlation-Context",
        "Request-Id",
    ];
    private readonly System.Net.IPNetwork[] _networks;
    private readonly byte[]? _secretHash;

    public TraceContextTrust Mode { get; }
    public string SecretHeader { get; }
    public bool RecordUntrustedParent { get; }

    private TraceContextPolicy(
        TraceContextTrust mode,
        System.Net.IPNetwork[] networks,
        byte[]? secretHash,
        string secretHeader,
        bool recordUntrustedParent
    )
    {
        Mode = mode;
        _networks = networks;
        _secretHash = secretHash;
        SecretHeader = secretHeader;
        RecordUntrustedParent = recordUntrustedParent;
    }

    public static TraceContextPolicy Create(RequestCorrelationOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        string[] networks = options.TrustedNetworks ?? [];
        string? secret = options.TrustedClientSecret;
        string header = options.TrustedClientSecretHeaderName;
        if (
            !Enum.IsDefined(options.IncomingTraceContext)
            || networks.Length > 64
            || string.IsNullOrEmpty(header)
            || header.Length > 64
            || !header.All(IsTokenCharacter)
            || string.Equals(
                header,
                "X-Bff-Secret",
                StringComparison.OrdinalIgnoreCase
            )
            || secret is not null && secret.Length is < 32 or > 4096
        )
        {
            throw new ArgumentException(
                "Invalid request correlation configuration."
            );
        }
        bool trusted =
            options.IncomingTraceContext == TraceContextTrust.Trusted;
        if (trusted != (networks.Length > 0 || secret is not null))
        {
            throw new ArgumentException(
                "Trusted trace context requires TrustedNetworks or TrustedClientSecret, and only Trusted mode accepts them."
            );
        }
        var parsed = new System.Net.IPNetwork[networks.Length];
        for (int index = 0; index < networks.Length; index++)
        {
            if (
                !System.Net.IPNetwork.TryParse(
                    networks[index]?.Trim(),
                    out System.Net.IPNetwork network
                )
                || network.PrefixLength == 0
            )
            {
                throw new ArgumentException(
                    "TrustedNetworks entries must be CIDR networks narrower than /0."
                );
            }
            parsed[index] = network;
        }
        return new TraceContextPolicy(
            options.IncomingTraceContext,
            parsed,
            secret is null
                ? null
                : SHA256.HashData(Encoding.UTF8.GetBytes(secret)),
            header,
            options.RecordUntrustedParent
        );
    }

    public TraceContextDecision Decide(
        StringValues traceParent,
        StringValues traceState,
        StringValues secret,
        IPAddress? peer
    )
    {
        bool valid = TryParseParent(traceParent, out ActivityContext parent);
        if (valid && Mode == TraceContextTrust.Trusted && Trusts(peer, secret))
        {
            string? state =
                traceState.Count == 0
                    ? null
                    : string.Join(',', traceState.ToArray());
            if (
                state is not null
                && (
                    state.Length > MaxTraceStateLength
                    || state.Any(character => character is < ' ' or > '~')
                )
            )
            {
                state = null;
            }
            return new TraceContextDecision(
                true,
                traceParent[0],
                state,
                default
            );
        }
        return new TraceContextDecision(
            false,
            null,
            null,
            valid ? parent : default
        );
    }

    public TraceContextDecision Apply(HttpContext context)
    {
        TraceContextDecision decision = Apply(
            context.Request.Headers,
            context.Connection.RemoteIpAddress
        );
        context.Features.Set(decision);
        return decision;
    }

    public TraceContextDecision Apply(
        IHeaderDictionary headers,
        IPAddress? peer
    )
    {
        TraceContextDecision decision = Decide(
            headers.TraceParent,
            headers.TraceState,
            headers[SecretHeader],
            peer
        );
        if (_secretHash is not null)
        {
            headers.Remove(SecretHeader);
        }
        if (decision.Accepted)
        {
            headers.Remove("Request-Id");
            if (decision.TraceState is null)
            {
                headers.Remove("tracestate");
            }
            else
            {
                headers.TraceState = decision.TraceState;
            }
        }
        else
        {
            // OpenTelemetry instrumentation re-extracts with its own propagator, which may read other headers.
            foreach (
                string name in UntrustedHeaders.Concat(
                    Propagators.DefaultTextMapPropagator.Fields
                        ?? Enumerable.Empty<string>()
                )
            )
            {
                headers.Remove(name);
            }
        }
        return decision;
    }

    private static bool TryParseParent(
        StringValues values,
        out ActivityContext parent
    )
    {
        parent = default;
        return values.Count == 1
            && values[0] is { Length: 55 } value
            && value.StartsWith("00-", StringComparison.Ordinal)
            && ActivityContext.TryParse(value, null, true, out parent)
            && parent.TraceId != default
            && parent.SpanId != default;
    }

    private static bool IsTokenCharacter(char character) =>
        char.IsAsciiLetterOrDigit(character)
        || "!#$%&'*+-.^_`|~".Contains(character, StringComparison.Ordinal);

    private bool Trusts(IPAddress? peer, StringValues secret)
    {
        if (peer is not null)
        {
            IPAddress address = peer.IsIPv4MappedToIPv6
                ? peer.MapToIPv4()
                : peer;
            if (_networks.Any(network => network.Contains(address)))
            {
                return true;
            }
        }
        return _secretHash is not null
            && secret.Count == 1
            && secret[0] is { Length: > 0 and <= 4096 } presented
            && CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(Encoding.UTF8.GetBytes(presented)),
                _secretHash
            );
    }
}

internal sealed class TrustedTraceContextPropagator(
    TraceContextPolicy policy,
    IHttpContextAccessor accessor,
    DistributedContextPropagator inner
) : DistributedContextPropagator
{
    public override IReadOnlyCollection<string> Fields => inner.Fields;

    public override void Inject(
        Activity? activity,
        object? carrier,
        PropagatorSetterCallback? setter
    ) => inner.Inject(activity, carrier, setter);

    public override void ExtractTraceIdAndState(
        object? carrier,
        PropagatorGetterCallback? getter,
        out string? traceId,
        out string? traceState
    )
    {
        if (policy.Mode == TraceContextTrust.Any)
        {
            inner.ExtractTraceIdAndState(
                carrier,
                getter,
                out traceId,
                out traceState
            );
            return;
        }
        TraceContextDecision decision = Resolve(carrier, getter, fresh: true);
        traceId = decision.Accepted ? decision.TraceParent : null;
        traceState = decision.Accepted ? decision.TraceState : null;
    }

    public override IEnumerable<KeyValuePair<string, string?>>? ExtractBaggage(
        object? carrier,
        PropagatorGetterCallback? getter
    ) =>
        policy.Mode == TraceContextTrust.Any
        || Resolve(carrier, getter, fresh: false).Accepted
            ? inner.ExtractBaggage(carrier, getter)
            : null;

    private static StringValues Read(
        object? carrier,
        PropagatorGetterCallback? getter,
        string name
    )
    {
        if (getter is null)
        {
            return StringValues.Empty;
        }
        getter(
            carrier,
            name,
            out string? value,
            out IEnumerable<string>? values
        );
        return value is not null ? new StringValues(value)
            : values is not null ? new StringValues([.. values])
            : StringValues.Empty;
    }

    private TraceContextDecision Resolve(
        object? carrier,
        PropagatorGetterCallback? getter,
        bool fresh
    )
    {
        // Hosting passes the request headers as the carrier; only that exact request is trusted for its peer.
        if (
            accessor.HttpContext is { } context
            && ReferenceEquals(context.Request.Headers, carrier)
        )
        {
            return fresh
                ? policy.Apply(context)
                : context.Features.Get<TraceContextDecision>()
                    ?? policy.Apply(context);
        }
        if (carrier is IHeaderDictionary headers)
        {
            // The first call already removed the secret, so a repeated decision would differ; baggage is dropped.
            if (!fresh)
            {
                return new TraceContextDecision(false, null, null, default);
            }
            TraceContextDecision decision = policy.Apply(headers, null);
            accessor.HttpContext?.Features.Set(decision);
            return decision;
        }
        return policy.Decide(
            Read(carrier, getter, "traceparent"),
            Read(carrier, getter, "tracestate"),
            Read(carrier, getter, policy.SecretHeader),
            null
        );
    }
}

internal sealed class CorrelationStartupFilter
    : IStartupFilter,
        IRequestCorrelationStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            TraceContextPolicy policy =
                app.ApplicationServices.GetRequiredService<TraceContextPolicy>();
            if (
                policy.Mode != TraceContextTrust.Any
                && app.ApplicationServices.GetService<DistributedContextPropagator>()
                    is not TrustedTraceContextPropagator
            )
            {
                throw new InvalidOperationException(
                    "Another DistributedContextPropagator replaced the Tasselli trace-context trust policy."
                );
            }
            app.UseMiddleware<CorrelationMiddleware>();
            next(app);
        };
}

internal sealed class CorrelationMiddleware(
    RequestDelegate next,
    TraceContextPolicy policy,
    ILoggerFactory loggers
)
{
    private readonly ILogger _logger = loggers.CreateLogger("Tasselli.Http");

    public async Task InvokeAsync(HttpContext context)
    {
        if (policy.Mode != TraceContextTrust.Any)
        {
            TraceContextDecision decision =
                context.Features.Get<TraceContextDecision>()
                ?? policy.Apply(context);
            if (
                policy.RecordUntrustedParent
                && decision.DroppedParent != default
                && context.Features.Get<IHttpActivityFeature>()?.Activity
                    is { } activity
            )
            {
                activity.AddLink(new ActivityLink(decision.DroppedParent));
                activity.SetTag(RequestCorrelation.UntrustedParentTag, true);
            }
        }
        string traceId = TasselliTraceId.Pin(context);
        context.Response.OnStarting(
            static state =>
            {
                (HttpContext http, string id) = ((HttpContext, string))state;
                http.Response.Headers[TasselliTraceId.HeaderName] = id;
                return Task.CompletedTask;
            },
            (context, traceId)
        );
        using (_logger.BeginScope(new TraceScope(traceId)))
        {
            await next(context);
        }
    }

    private sealed class TraceScope(string traceId)
        : IReadOnlyList<KeyValuePair<string, object?>>
    {
        public int Count => 1;

        public KeyValuePair<string, object?> this[int index] =>
            index == 0
                ? new("TraceId", traceId)
                : throw new ArgumentOutOfRangeException(nameof(index));

        public IEnumerator<KeyValuePair<string, object?>> GetEnumerator()
        {
            yield return this[0];
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

        public override string ToString() => "TraceId:" + traceId;
    }
}
