using System.Threading.Channels;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection.Crypto;

namespace Tasselli.Detection.Signals;

// The non-blocking front of the signal path: one bounded queue per severity,
// so a flood of one severity fills only its own queue. Nothing here touches a
// database or a key; SignalFlushService seals and writes. Queues use
// FullMode.Wait so TryWrite reports a full queue instead of discarding.
// TryWrite only checks and queues what it is given; Drain, on the flush
// side, gives a raw signal its id and subject key, clips text fields to the
// codec limits (attacker-influenced values are never a reason to lose a
// signal), cuts IPv4 sources to /24 when SourcePrecision is Truncated and
// counts the signal, before anything is sealed. A text field longer than its
// byte limit in characters is cut to that length by TryWrite; raw signals
// from the decoy observer carry inputs bounded upstream and are cut at drain.
internal sealed class SecuritySignalWriter
    : ISecuritySignalWriter,
        IRawSignalWriter
{
    // A flush starts early once this many signals are queued.
    internal const int FlushThreshold = 500;

    // Highest severity first: a flush fills its batch in this order.
    private static readonly SecuritySeverity[] DrainOrder =
    [
        SecuritySeverity.Critical,
        SecuritySeverity.High,
        SecuritySeverity.Medium,
        SecuritySeverity.Low,
        SecuritySeverity.Info,
    ];

    private readonly Channel<Queued>[] _queues;
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
        }
    );
    private readonly NetworkPrecision _precision;
    private int _pending;

    // Signals queued and not yet drained.
    internal int Pending => Volatile.Read(ref _pending);

    // Completes a read when a flush is due, early or at its interval.
    internal ChannelReader<bool> Wake => _wake.Reader;

    public SecuritySignalWriter(IOptions<DetectionOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        DetectionOptions settings = options.Value;
        _precision = settings.SourcePrecision;
        _queues = new Channel<Queued>[DrainOrder.Length];
        foreach (SecuritySeverity severity in DrainOrder)
        {
            _queues[(int)severity] = Channel.CreateBounded<Queued>(
                new BoundedChannelOptions(settings.QueueCapacity)
                {
                    FullMode = BoundedChannelFullMode.Wait,
                    SingleReader = true,
                    SingleWriter = false,
                }
            );
        }
    }

    public bool TryWrite(SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        if (
            !Enum.IsDefined(signal.Severity)
            || signal.Rule is null
            || !SecurityRules.IsValid(signal.Rule)
        )
        {
            Dropped(signal.Severity, "invalid");
            return false;
        }
        // A drill flag without a run is never trusted: such a signal would
        // share the drill cap and be mailed as a drill alert.
        return Enqueue(
            signal.Severity,
            new Queued(
                Bounded(signal),
                default,
                signal.Drill && signal.DrillRunId is null
            )
        );
    }

    // The decoy observer's entry: its rules are constants, checked again
    // at drain.
    public bool TryWriteRaw(in RawSignal signal)
    {
        if (!Enum.IsDefined(signal.Severity))
        {
            Dropped(signal.Severity, "invalid");
            return false;
        }
        return Enqueue(signal.Severity, new Queued(null, signal, false));
    }

    // Wakes the flush for its interval, through the channel an early flush
    // uses, so the loop waits on one thing.
    internal void WakeFlush() => _wake.Writer.TryWrite(true);

    // Moves up to max queued signals into the list, highest severity first,
    // each finished as the class comment says; returns how many left the
    // queues (a raw signal with an invalid rule leaves and is counted as
    // dropped).
    internal int Drain(List<SecuritySignal> into, int max)
    {
        int moved = 0;
        foreach (SecuritySeverity severity in DrainOrder)
        {
            ChannelReader<Queued> reader = _queues[(int)severity].Reader;
            while (into.Count < max && reader.TryRead(out Queued next))
            {
                moved++;
                if (Finish(next) is { } signal)
                {
                    into.Add(signal);
                    DetectionTelemetry.Signals.Add(
                        1,
                        new KeyValuePair<string, object?>(
                            "severity",
                            Name(signal.Severity)
                        ),
                        new KeyValuePair<string, object?>(
                            "rule",
                            RuleTag(signal.Rule)
                        )
                    );
                }
            }
        }
        Interlocked.Add(ref _pending, -moved);
        return moved;
    }

    // The metric rule tag: decoy rules fold into one value so a metrics
    // backend is not a decoy oracle.
    internal static string RuleTag(string rule) =>
        rule.StartsWith("decoy.", StringComparison.Ordinal)
            ? DetectionTelemetry.DeceptionRule
            : rule;

    private bool Enqueue(SecuritySeverity severity, Queued item)
    {
        if (!_queues[(int)severity].Writer.TryWrite(item))
        {
            Dropped(severity, "full");
            return false;
        }
        if (Interlocked.Increment(ref _pending) >= FlushThreshold)
        {
            WakeFlush();
        }
        return true;
    }

    private SecuritySignal? Finish(Queued item)
    {
        if (item.Signal is { } signal)
        {
            return Sanitize(
                item.ClearDrill ? signal with { Drill = false } : signal
            );
        }
        if (!SecurityRules.IsValid(item.Raw.Rule))
        {
            Dropped(item.Raw.Severity, "invalid");
            return null;
        }
        return Sanitize(item.Raw.ToSignal(Guid.NewGuid()));
    }

    // Cuts each text field to its byte limit in characters. Every character
    // is at least one UTF-8 byte, so the clip at drain gives the same text;
    // short fields keep the signal as it is.
    private static SecuritySignal Bounded(SecuritySignal signal)
    {
        string? placement = Cap(
            signal.PlacementKey,
            SignalPlaintextCodec.PlacementBytes
        );
        string? source = Cap(
            signal.SourcePartition,
            SignalPlaintextCodec.SourceBytes
        );
        string? subject = Cap(
            signal.SubjectKey,
            SignalPlaintextCodec.SubjectBytes
        );
        string? actor = Cap(signal.ActorKey, SignalPlaintextCodec.ActorBytes);
        string? detail = Cap(signal.Detail, SignalPlaintextCodec.DetailBytes);
        if (
            ReferenceEquals(placement, signal.PlacementKey)
            && ReferenceEquals(source, signal.SourcePartition)
            && ReferenceEquals(subject, signal.SubjectKey)
            && ReferenceEquals(actor, signal.ActorKey)
            && ReferenceEquals(detail, signal.Detail)
        )
        {
            return signal;
        }
        return signal with
        {
            PlacementKey = placement,
            SourcePartition = source,
            SubjectKey = subject,
            ActorKey = actor,
            Detail = detail,
        };
    }

    private static string? Cap(string? value, int maximum) =>
        value is { Length: var length } && length > maximum
            ? value[..maximum]
            : value;

    private SecuritySignal Sanitize(SecuritySignal signal)
    {
        string? placement = Normal(
            SignalText.Clip(
                signal.PlacementKey,
                SignalPlaintextCodec.PlacementBytes
            )
        );
        string? source = Normal(
            SignalText.Clip(
                _precision == NetworkPrecision.Truncated
                    ? SignalText.TruncateSource(
                        SignalText.Clip(
                            signal.SourcePartition,
                            SignalPlaintextCodec.SourceBytes
                        )
                    )
                    : signal.SourcePartition,
                SignalPlaintextCodec.SourceBytes
            )
        );
        string? subject = Normal(
            SignalText.Clip(
                signal.SubjectKey,
                SignalPlaintextCodec.SubjectBytes
            )
        );
        string? actor = Normal(
            SignalText.Clip(signal.ActorKey, SignalPlaintextCodec.ActorBytes)
        );
        string? detail = SignalText.Clip(
            signal.Detail,
            SignalPlaintextCodec.DetailBytes
        );
        if (
            ReferenceEquals(placement, signal.PlacementKey)
            && ReferenceEquals(source, signal.SourcePartition)
            && ReferenceEquals(subject, signal.SubjectKey)
            && ReferenceEquals(actor, signal.ActorKey)
            && ReferenceEquals(detail, signal.Detail)
        )
        {
            return signal;
        }
        return signal with
        {
            PlacementKey = placement,
            SourcePartition = source,
            SubjectKey = subject,
            ActorKey = actor,
            Detail = detail,
        };
    }

    private static string? Normal(string? value) =>
        string.IsNullOrEmpty(value) ? null : value;

    private static void Dropped(SecuritySeverity severity, string reason) =>
        DetectionTelemetry.SignalsDropped.Add(
            1,
            new KeyValuePair<string, object?>("severity", Name(severity)),
            new KeyValuePair<string, object?>("reason", reason)
        );

    private static string Name(SecuritySeverity severity) =>
        Enum.IsDefined(severity) ? severity.ToString() : "unknown";

    // A queued signal: the caller's signal, or the raw fields of a decoy
    // signal when Signal is null. ClearDrill drops a drill flag that came
    // without a run.
    private readonly record struct Queued(
        SecuritySignal? Signal,
        RawSignal Raw,
        bool ClearDrill
    );
}
