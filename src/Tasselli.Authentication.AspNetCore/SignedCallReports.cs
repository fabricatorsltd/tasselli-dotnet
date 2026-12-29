using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.SignedCalls;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

// Why a call was refused, as the log and the counter say it. The answer is the
// same for all of them.
internal static class SignedCallRefusal
{
    public const string Unsigned = "unsigned";
    public const string Malformed = "malformed";
    public const string Https = "https";
    public const string Method = "method";
    public const string Body = "body";
    public const string UnknownKey = "unknown-key";
    public const string Signature = "signature";
    public const string Receiver = "receiver";
    public const string Age = "age";
    public const string Context = "context";
}

// The log entry, the metrics and the signals of each call. None of them has
// the user, the account, the context, the target or a signature.
internal sealed class SignedCallReports(
    IOptions<SignedCallReceiverOptions> options,
    TimeProvider time,
    ILogger<SignedCallMiddleware> logger,
    IServiceProvider services
)
{
    internal const string InvalidRule = "tasselli.signed-call.invalid";
    internal const string StaleRule = "tasselli.signed-call.stale";
    internal const int MaximumSenders = 4096;

    private const string Unknown = "unknown";

    private static readonly TimeSpan Pause = TimeSpan.FromHours(1);
    private static readonly TimeSpan CleaningPause = TimeSpan.FromMinutes(1);

    private readonly ISecuritySignalWriter? _signals =
        services.GetService<ISecuritySignalWriter>();

    private readonly ConcurrentDictionary<Sender, long> _signalled = new();
    private long _cleaned = time.GetTimestamp();
    private int _late;

    public void Verified(HttpContext context, in SignedCallParameters sent)
    {
        SignedCallMetrics.Count("verified", sent.Caller);
        string address = context.GetClientIp() ?? Unknown;
        if (logger.IsEnabled(LogLevel.Information))
        {
            SignedCallLog.Verified(
                logger,
                sent.RequestId,
                sent.Caller,
                sent.KeyId,
                address
            );
        }
    }

    // sent is what the request says about itself, null when it is not in its
    // form.
    public void Refused(
        HttpContext context,
        string reason,
        SignedCallParameters? sent
    )
    {
        string address = context.GetClientIp() ?? Unknown;
        string named = sent?.Caller ?? Unknown;
        string caller = options.Value.Callers.ContainsKey(named)
            ? named
            : Unknown;
        SignedCallMetrics.Count(reason, caller);
        SignedCallLog.Refused(
            logger,
            reason,
            named,
            sent?.KeyId ?? Unknown,
            address
        );
        if (
            reason
            is SignedCallRefusal.Signature
                or SignedCallRefusal.UnknownKey
        )
        {
            Signal(
                new(InvalidRule, caller, context.GetClientIpPartition()),
                SecuritySeverity.Medium,
                "had a wrong signature or an unknown key id.",
                context
            );
        }
        else if (reason == SignedCallRefusal.Age)
        {
            Signal(
                new(StaleRule, caller, context.GetClientIpPartition()),
                SecuritySeverity.Low,
                "was too old, or the clock of its caller is ahead.",
                context
            );
        }
    }

    // After Verified: the same call arrived twice.
    public void Repeated(SignedCall call)
    {
        SignedCallMetrics.Count("repeated", call.Caller);
        SignedCallLog.Repeated(logger, call.RequestId, call.Caller);
    }

    // The type only: a message of a database can hold values.
    public void Unrecorded(SignedCall call, Exception error)
    {
        SignedCallMetrics.Count("unrecorded", call.Caller);
        SignedCallLog.Unrecorded(
            logger,
            call.RequestId,
            call.Caller,
            error.GetType().Name
        );
    }

    // Once per process: every request finds the same order.
    public void Late()
    {
        if (Interlocked.Exchange(ref _late, 1) == 0)
        {
            SignedCallLog.Late(logger);
        }
    }

    private void Signal(
        Sender sender,
        SecuritySeverity severity,
        string what,
        HttpContext context
    )
    {
        if (_signals is not { } writer || !IsDue(sender))
        {
            return;
        }
        try
        {
            writer.TryWrite(
                new SecuritySignal(
                    Guid.NewGuid(),
                    sender.Rule,
                    severity,
                    time.GetUtcNow()
                )
                {
                    SourcePartition = context.GetClientIpPartition(),
                    Detail = $"A signed call of caller {sender.Caller} {what}",
                }
            );
        }
#pragma warning disable CA1031 // A broken writer never changes the answer; the writer counts what it refuses.
        catch (Exception) { }
#pragma warning restore CA1031
    }

    // One an hour for each rule, caller and network. When too many networks are
    // tracked, new ones share one entry, so a flood hides no rule.
    private bool IsDue(Sender sender)
    {
        long now = time.GetTimestamp();
        if (
            _signalled.Count >= MaximumSenders
            && !_signalled.ContainsKey(sender)
        )
        {
            Clean(now);
            if (_signalled.Count >= MaximumSenders)
            {
                sender = sender with { Network = "*" };
            }
        }
        while (true)
        {
            if (_signalled.TryAdd(sender, now))
            {
                return true;
            }
            if (_signalled.TryGetValue(sender, out long last))
            {
                if (time.GetElapsedTime(last, now) < Pause)
                {
                    return false;
                }
                if (_signalled.TryUpdate(sender, now, last))
                {
                    return true;
                }
            }
        }
    }

    // Once a minute at most: a flood must not pay for a look at every entry.
    private void Clean(long now)
    {
        long last = Interlocked.Read(ref _cleaned);
        if (
            time.GetElapsedTime(last, now) < CleaningPause
            || Interlocked.CompareExchange(ref _cleaned, now, last) != last
        )
        {
            return;
        }
        foreach ((Sender old, long at) in _signalled)
        {
            if (time.GetElapsedTime(at, now) >= Pause)
            {
                _signalled.TryRemove(old, out _);
            }
        }
    }

    private readonly record struct Sender(
        string Rule,
        string Caller,
        string Network
    );
}

// On the Authentication meter. caller is a configured name or unknown.
internal static class SignedCallMetrics
{
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> Requests =
        Telemetry.CreateCounter<long>(
            "tasselli.signed_calls.requests",
            description: "Requests to a receiver of signed calls by caller and outcome: verified, or the reason of the refusal. A verified call that is refused as a copy counts again as repeated, and one that could not be recorded as unrecorded."
        );

    private static readonly Histogram<long> Ages =
        Telemetry.CreateHistogram<long>(
            "tasselli.signed_calls.age",
            "s",
            "Age of the calls with a right signature by caller; negative when the clock of the caller is ahead."
        );

    public static void Count(string outcome, string caller) =>
        Requests.Add(
            1,
            new KeyValuePair<string, object?>("outcome", outcome),
            new KeyValuePair<string, object?>("caller", caller)
        );

    public static void Age(long seconds, string caller) =>
        Ages.Record(
            seconds,
            new KeyValuePair<string, object?>("caller", caller)
        );
}

internal static partial class SignedCallLog
{
    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Signed call {RequestId} of {Caller} with the key {KeyId} from {Address} was verified."
    )]
    internal static partial void Verified(
        ILogger logger,
        string requestId,
        string caller,
        string keyId,
        string address
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "A request was refused as a signed call: {Reason}. Caller {Caller}, key {KeyId}, from {Address}."
    )]
    internal static partial void Refused(
        ILogger logger,
        string reason,
        string caller,
        string keyId,
        string address
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Signed call {RequestId} of {Caller} arrived before, and this copy was refused."
    )]
    internal static partial void Repeated(
        ILogger logger,
        string requestId,
        string caller
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Signed call {RequestId} of {Caller} could not be recorded and was not run: {ErrorType}."
    )]
    internal static partial void Unrecorded(
        ILogger logger,
        string requestId,
        string caller,
        string errorType
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The check of signed calls ran after routing, authentication or a started response, and such a request gets a 503. Call AddTasselliSignedCallReceiver before the registration that adds them."
    )]
    internal static partial void Late(ILogger logger);
}
