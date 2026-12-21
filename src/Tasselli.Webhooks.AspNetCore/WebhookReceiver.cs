using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Security.Detection;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Webhooks;

namespace Tasselli.Webhooks.AspNetCore;

/// <summary>The verified message a webhook handler runs for, set by RequireWebhookSignature.</summary>
public interface IWebhookReceiptFeature
{
    /// <summary>The receiver name.</summary>
    string Receiver { get; }

    /// <summary>The partition of the keys that verified the message; empty for static secrets. It is not signed: the handler checks that the tenant the payload names is this partition.</summary>
    string Partition { get; }

    /// <summary>The message id, or the lowercase hex SHA-256 of the body for a scheme that carries no id.</summary>
    string Id { get; }

    /// <summary>The signed timestamp; null for a scheme that signs none.</summary>
    DateTimeOffset? Timestamp { get; }
}

/// <summary>Registers inbound webhook receivers. A host that does not call it sees no change.</summary>
public static class WebhookReceiverRegistration
{
    /// <summary>
    /// Declares a named receiver and checks its options at start. Protect an endpoint with
    /// RequireWebhookSignature(name), and register a receipt store: AddTasselliWebhookReceipts, or
    /// AddTasselliWebhookMemoryReceipts in Development. A name outside 1 to 64 of a-z, 0-9, '.', '_' and '-'
    /// throws ArgumentException; a name declared twice throws InvalidOperationException.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <param name="name">The receiver name.</param>
    /// <param name="configure">Sets the options.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookReceiver(
        this IServiceCollection services,
        string name,
        Action<WebhookReceiverOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        if (!WebhookReceiverText.IsName(name))
        {
            throw new ArgumentException(
                "A receiver name has 1 to 64 of a-z, 0-9, '.', '_' and '-'.",
                nameof(name)
            );
        }
        WebhookReceiverNames names = Names(services);
        if (!names.Add(name))
        {
            throw new InvalidOperationException(
                "The webhook receiver " + name + " is declared once."
            );
        }
        services
            .AddOptions<WebhookReceiverOptions>(name)
            .Configure(configure)
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IValidateOptions<WebhookReceiverOptions>,
                WebhookReceiverOptionsValidator
            >()
        );
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<WebhookReceiverSignals>();
        return services;
    }

    /// <summary>
    /// Keeps receipts in memory, on this instance only, for tests and development. Start fails outside the
    /// Development environment. A store registered before stays.
    /// </summary>
    /// <param name="services">The service collection.</param>
    /// <returns>The service collection.</returns>
    public static IServiceCollection AddTasselliWebhookMemoryReceipts(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<
            IWebhookReceiptStore,
            MemoryWebhookReceiptStore
        >();
        services
            .AddOptions<MemoryReceiptsGuard>()
            .Validate<IHostEnvironment>(
                (_, environment) => environment.IsDevelopment(),
                "AddTasselliWebhookMemoryReceipts is for the Development environment: register AddTasselliWebhookReceipts."
            )
            .ValidateOnStart();
        return services;
    }

    /// <summary>
    /// Verifies the requests of the endpoint with the named receiver before the endpoint binds its parameters,
    /// and runs the handler once per message. Over MaximumBodyBytes answers 413; unknown keys or any signature
    /// failure 401 Webhooks.InvalidSignature with no detail; a message being processed 409 Webhooks.InProgress
    /// with Retry-After: 5; a processed message 200 without the handler; a store failure 503 without the
    /// handler. A 2xx of the handler marks the message processed for ReplayWindow; an exception or another
    /// status deletes the receipt so the sender's retry runs again. The endpoint fails to build when the
    /// receiver is not declared or no IWebhookReceiptStore is registered.
    /// </summary>
    /// <typeparam name="TBuilder">The endpoint convention builder type.</typeparam>
    /// <param name="builder">The endpoint or group.</param>
    /// <param name="name">The receiver name.</param>
    /// <returns>The builder.</returns>
    public static TBuilder RequireWebhookSignature<TBuilder>(
        this TBuilder builder,
        string name
    )
        where TBuilder : IEndpointConventionBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var marker = new WebhookReceiverEndpoint(name);
        builder.Add(endpoint => endpoint.Metadata.Add(marker));
        builder.Finally(endpoint =>
        {
            if (!endpoint.Metadata.Contains(marker))
            {
                return;
            }
            if (endpoint.Metadata.OfType<WebhookReceiverEndpoint>().Count() > 1)
            {
                throw new InvalidOperationException(
                    "More than one RequireWebhookSignature applies to "
                        + endpoint.DisplayName
                        + ". Declare one."
                );
            }
            IServiceProvider services = endpoint.ApplicationServices;
            if (
                services.GetService<WebhookReceiverNames>() is not { } names
                || !names.Contains(name)
            )
            {
                throw new InvalidOperationException(
                    "RequireWebhookSignature names a receiver that AddTasselliWebhookReceiver did not declare: "
                        + name
                        + "."
                );
            }
            if (
                services.GetService<IServiceProviderIsService>() is { } known
                && !known.IsService(typeof(IWebhookReceiptStore))
            )
            {
                throw new InvalidOperationException(
                    "RequireWebhookSignature needs a receipt store: register AddTasselliWebhookReceipts."
                );
            }
            RequestDelegate next = endpoint.RequestDelegate
                ?? throw new InvalidOperationException(
                    "The endpoint has no request delegate to protect."
                );
            endpoint.RequestDelegate = context =>
                WebhookReceiverFilter.InvokeAsync(context, next, name);
        });
        return builder;
    }

    private static WebhookReceiverNames Names(IServiceCollection services)
    {
        if (
            services
                .FirstOrDefault(item =>
                    item.ServiceType == typeof(WebhookReceiverNames)
                )
                ?.ImplementationInstance
            is WebhookReceiverNames names
        )
        {
            return names;
        }
        var created = new WebhookReceiverNames();
        services.AddSingleton(created);
        return created;
    }
}

// The receivers the host declared.
internal sealed class WebhookReceiverNames
{
    private readonly HashSet<string> _names = new(StringComparer.Ordinal);

    public bool Add(string name)
    {
        lock (_names)
        {
            return _names.Add(name);
        }
    }

    public bool Contains(string name)
    {
        lock (_names)
        {
            return _names.Contains(name);
        }
    }
}

// The endpoint metadata of RequireWebhookSignature.
internal sealed record WebhookReceiverEndpoint(string Name);

// Validated at start when the memory store is registered.
internal sealed class MemoryReceiptsGuard;

internal sealed record WebhookReceiptFeature(
    string Receiver,
    string Partition,
    string Id,
    DateTimeOffset? Timestamp
) : IWebhookReceiptFeature
{
    public override string ToString() => "[webhook receipt feature]";
}

// The steps of RequireWebhookSignature, in order: the declared size, the
// body read up to the limit, the keys, the signature, the receipt, the
// handler, then the receipt's completion or release. The body is read before
// the keys so an oversized body answers 413 whether or not the partition
// exists.
internal static class WebhookReceiverFilter
{
    private const string Processed = "processed";
    private const string Duplicate = "duplicate";
    private const string InProgressOutcome = "in-progress";
    private const string Invalid = "invalid";
    private const string Stale = "stale";
    private const string TooLarge = "too-large";
    private const string UnknownKeys = "unknown-keys";
    private const string StoreFailed = "store-failed";

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    // The parsed static secrets of each options instance; a reload of the
    // options builds a new instance and so parses them again.
    private static readonly ConditionalWeakTable<
        WebhookReceiverOptions,
        StrongBox<WebhookReceiverKeys?>
    > StaticKeys = [];

    public static async Task InvokeAsync(
        HttpContext context,
        RequestDelegate next,
        string name
    )
    {
        IServiceProvider services = context.RequestServices;
        WebhookReceiverOptions options = services
            .GetRequiredService<IOptionsMonitor<WebhookReceiverOptions>>()
            .Get(name);
        ILogger logger = services
            .GetRequiredService<ILoggerFactory>()
            .CreateLogger("Tasselli.Webhooks.Receiver");
        TimeProvider clock = services.GetRequiredService<TimeProvider>();

        if (context.Request.ContentLength > options.MaximumBodyBytes)
        {
            Count(logger, name, TooLarge);
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }
        byte[]? body = await ReadAsync(
            context.Request.Body,
            context.Request.ContentLength,
            options.MaximumBodyBytes,
            context.RequestAborted
        );
        if (body is null)
        {
            Count(logger, name, TooLarge);
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }
        WebhookReceiverKeys? keys = options.SecretsAsync is { } find
            ? await find(context, context.RequestAborted)
            : StaticKeys
                .GetValue(options, static value => new(value.StaticKeys()))
                .Value;
        // A partition outside its grammar, such as a raw route value with a
        // trailing space, is answered as unknown keys: a caller can reach it.
        if (keys is null || !WebhookReceiverText.IsPartition(keys.Partition))
        {
            Count(logger, name, UnknownKeys);
            await RefuseAsync(context);
            return;
        }
        if (!keys.IsValid())
        {
            throw new InvalidOperationException(
                "SecretsAsync of the webhook receiver "
                    + name
                    + " returned keys outside their grammar."
            );
        }
        // The handler and model binding read the verified bytes.
        context.Request.Body = new MemoryStream(body, writable: false);

        bool repeated = false;
        string? Header(string header)
        {
            StringValues values = context.Request.Headers[header];
            if (values.Count > 1)
            {
                repeated = true;
            }
            return values.Count == 1 ? values[0] : null;
        }
        WebhookReceiverCheck check = WebhookReceiverVerifier.Verify(
            options.Scheme,
            keys.Keys,
            Header,
            body,
            clock.GetUtcNow(),
            options.Tolerance
        );
        WebhookVerification verification = repeated
            ? WebhookVerification.Malformed
            : check.Verification;
        if (verification != WebhookVerification.Valid)
        {
            WebhookReceiverSignals signals =
                services.GetRequiredService<WebhookReceiverSignals>();
            if (verification == WebhookVerification.OutsideTolerance)
            {
                Count(logger, name, Stale);
                signals.Stale(name);
            }
            else
            {
                Count(logger, name, Invalid);
                signals.SignatureInvalid(name, context.GetClientIpPartition());
            }
            await RefuseAsync(context);
            return;
        }

        var key = new WebhookReceiptKey(
            name,
            keys.Partition,
            check.Id ?? Convert.ToHexStringLower(SHA256.HashData(body))
        );
        IWebhookReceiptStore store =
            services.GetRequiredService<IWebhookReceiptStore>();
        WebhookReceiptClaim claim;
        try
        {
            claim = await store.ClaimAsync(
                key,
                options.ProcessingLease,
                context.RequestAborted
            );
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !context.RequestAborted.IsCancellationRequested
            )
        {
            // Never run unrecorded.
            logger.LogError(
                "Webhook receiver {Receiver} could not claim a receipt: {ErrorType}.",
                name,
                error.GetType().Name
            );
            Count(logger, name, StoreFailed);
            context.Response.StatusCode =
                StatusCodes.Status503ServiceUnavailable;
            context.Response.Headers.CacheControl = "no-store";
            return;
        }
        if (claim.Outcome == WebhookReceiptOutcome.Processed)
        {
            // A 4xx would make the sender retry until its own maximum age.
            Count(logger, name, Duplicate);
            context.Response.StatusCode = StatusCodes.Status200OK;
            context.Response.Headers.CacheControl = "no-store";
            return;
        }
        if (claim.Outcome == WebhookReceiptOutcome.InProgress)
        {
            Count(logger, name, InProgressOutcome);
            context.Response.Headers.RetryAfter = "5";
            await WriteAsync(
                context,
                Error.Conflict(
                    WebhookErrors.InProgress,
                    "The message is being processed; retry later."
                ),
                StatusCodes.Status409Conflict
            );
            return;
        }

        context.Features.Set<IWebhookReceiptFeature>(
            new WebhookReceiptFeature(
                name,
                keys.Partition,
                key.Id,
                check.Timestamp is { } seconds
                    ? DateTimeOffset.FromUnixTimeSeconds(seconds)
                    : null
            )
        );
        try
        {
            await next(context);
        }
        catch
        {
            await ReleaseAsync(store, key, claim.LeaseToken, logger, name);
            throw;
        }
        if (context.Response.StatusCode is >= 200 and < 300)
        {
            try
            {
                await store.CompleteAsync(
                    key,
                    claim.LeaseToken,
                    clock.GetUtcNow() + options.ReplayWindow,
                    CancellationToken.None
                );
                Count(logger, name, Processed);
            }
            catch (Exception error)
            {
                // The handler ran and answered; the receipt stays processing
                // until its lease ends, and a retry after that runs again.
                logger.LogError(
                    "Webhook receiver {Receiver} could not complete a receipt: {ErrorType}.",
                    name,
                    error.GetType().Name
                );
                Count(logger, name, StoreFailed);
            }
            return;
        }
        await ReleaseAsync(store, key, claim.LeaseToken, logger, name);
    }

    // Null when the body is over the limit. The declared length sizes a buffer
    // only once at least a sixteenth of that size has arrived, so a caller
    // that declares a large body and sends none of it pins nothing.
    internal static async Task<byte[]?> ReadAsync(
        Stream body,
        long? declared,
        int maximum,
        CancellationToken cancellationToken
    )
    {
        byte[] buffer = new byte[Math.Min(1024, maximum)];
        byte[]? extra = null;
        int length = 0;
        while (true)
        {
            int read;
            if (length < buffer.Length)
            {
                read = await body.ReadAsync(
                    buffer.AsMemory(length),
                    cancellationToken
                );
            }
            else
            {
                // One more byte tells a full buffer that is the whole body
                // from a longer one, whatever length was declared.
                extra ??= new byte[1];
                read = await body.ReadAsync(extra, cancellationToken);
                if (read > 0)
                {
                    if (length == maximum)
                    {
                        return null;
                    }
                    Array.Resize(ref buffer, Grown(length, declared, maximum));
                    buffer[length] = extra[0];
                }
            }
            if (read == 0)
            {
                // The request body from here on: exact, and never pooled.
                return length == buffer.Length ? buffer : buffer[..length];
            }
            length += read;
        }
    }

    private static int Grown(int length, long? declared, int maximum) =>
        (int)(
            declared is { } known && known > length && known <= maximum
                ? Math.Min(known, length * 16L)
                : Math.Min(maximum, length * 2L)
        );

    private static async Task ReleaseAsync(
        IWebhookReceiptStore store,
        WebhookReceiptKey key,
        Guid leaseToken,
        ILogger logger,
        string name
    )
    {
        try
        {
            await store.ReleaseAsync(key, leaseToken, CancellationToken.None);
        }
        catch (Exception error)
        {
            // The receipt stays processing until its lease ends; the
            // sender's retry after that runs again.
            logger.LogError(
                "Webhook receiver {Receiver} could not release a receipt: {ErrorType}.",
                name,
                error.GetType().Name
            );
            Count(logger, name, StoreFailed);
        }
    }

    // One answer for every refusal, so a sender cannot tell unknown keys, a
    // wrong key, a malformed header or a stale timestamp apart.
    private static Task RefuseAsync(HttpContext context) =>
        WriteAsync(
            context,
            Error.Unauthorized(
                WebhookErrors.InvalidSignature,
                "The webhook signature is not valid."
            ),
            StatusCodes.Status401Unauthorized
        );

    private static Task WriteAsync(HttpContext context, Error error, int status)
    {
        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        return context.Response.WriteAsJsonAsync(
            new ResultEnvelope<object>(false, null, error)
            {
                TraceId = TasselliTraceId.Get(context),
            },
            Json,
            context.RequestAborted
        );
    }

    // The counter carries the outcome only; the log adds the receiver name.
    private static void Count(ILogger logger, string name, string outcome)
    {
        WebhookTelemetry.Count(
            WebhookTelemetry.ReceiverRequests,
            "outcome",
            outcome
        );
        LogLevel level = outcome is Processed or Duplicate
            ? LogLevel.Debug
            : LogLevel.Information;
        if (logger.IsEnabled(level))
        {
            logger.Log(
                level,
                "Webhook receiver {Receiver} answered {Outcome}.",
                name,
                outcome
            );
        }
    }
}

// The detection signals of receivers, each limited to one per key and hour
// on this node. The detail names no partition, id or key. The stale keys are
// one per declared receiver and kept apart from the source keys, so sources
// that fill their map cannot silence the stale rule.
internal sealed class WebhookReceiverSignals(
    IServiceProvider services,
    TimeProvider clock
)
{
    internal const string SignatureInvalidRule =
        "tasselli.webhook.receiver.signature-invalid";
    internal const string StaleRule = "tasselli.webhook.receiver.stale";

    internal const int MaximumKeys = 4096;

    private static readonly long Hour = TimeSpan.FromHours(1).Ticks;

    private readonly ISecuritySignalWriter? _writer =
        services.GetService<ISecuritySignalWriter>();

    private readonly ConcurrentDictionary<string, long> _last = new(
        StringComparer.Ordinal
    );

    private readonly ConcurrentDictionary<string, long> _stale = new(
        StringComparer.Ordinal
    );

    public void SignatureInvalid(string receiver, string source) =>
        Write(
            _last,
            SignatureInvalidRule + ":" + receiver + ":" + source,
            SignatureInvalidRule,
            source,
            "An inbound webhook of receiver "
                + receiver
                + " had a missing, malformed or wrong signature."
        );

    public void Stale(string receiver) =>
        Write(
            _stale,
            StaleRule + ":" + receiver,
            StaleRule,
            null,
            "An inbound webhook of receiver "
                + receiver
                + " had a valid signature and a timestamp outside the tolerance."
        );

    private void Write(
        ConcurrentDictionary<string, long> last,
        string key,
        string rule,
        string? source,
        string detail
    )
    {
        if (_writer is not { } writer)
        {
            return;
        }
        DateTimeOffset now = clock.GetUtcNow();
        long ticks = now.UtcTicks;
        if (last.Count >= MaximumKeys)
        {
            foreach (
                KeyValuePair<string, long> old in last.Where(item =>
                    item.Value < ticks - Hour
                )
            )
            {
                last.TryRemove(old.Key, out _);
            }
            // Many sources in one hour: a new key is not tracked and raises
            // no signal, so no tracked key loses its limit.
            if (last.Count >= MaximumKeys && !last.ContainsKey(key))
            {
                return;
            }
        }
        bool send = false;
        last.AddOrUpdate(
            key,
            _ =>
            {
                send = true;
                return ticks;
            },
            (_, last) =>
            {
                if (ticks - last < Hour)
                {
                    return last;
                }
                send = true;
                return ticks;
            }
        );
        if (send)
        {
            writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    rule,
                    SecuritySeverity.Low,
                    now
                )
                {
                    SourcePartition = source,
                    Detail = detail,
                }
            );
        }
    }
}
