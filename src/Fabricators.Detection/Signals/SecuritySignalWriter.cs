using System.Threading.Channels;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Crypto;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.Signals;

// The non-blocking front of the signal path: one bounded queue per severity,
// so a flood of one severity fills only its own queue. Nothing here touches a
// database or a key; SignalFlushService seals and writes. Queues use
// FullMode.Wait so TryWrite reports a full queue instead of discarding. Text
// fields are clipped to the codec limits here (attacker-influenced values are
// never a reason to lose a signal) and IPv4 sources are cut to /24 when
// SourcePrecision is Truncated, before anything is sealed.
internal sealed class SecuritySignalWriter : ISecuritySignalWriter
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

    private readonly Channel<SecuritySignal>[] _queues;
    private readonly Channel<bool> _wake = Channel.CreateBounded<bool>(
        new BoundedChannelOptions(1)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
        }
    );
    private readonly NetworkPrecision _precision;
    private int _pending;

    public SecuritySignalWriter(IOptions<DetectionOptions> options)
    {
        ArgumentNullException.ThrowIfNull(options);
        DetectionOptions settings = options.Value;
        _precision = settings.SourcePrecision;
        _queues = new Channel<SecuritySignal>[DrainOrder.Length];
        foreach (SecuritySeverity severity in DrainOrder)
        {
            _queues[(int)severity] = Channel.CreateBounded<SecuritySignal>(
                new BoundedChannelOptions(settings.QueueCapacity)
                {
                    FullMode = BoundedChannelFullMode.Wait,
                    SingleReader = true,
                    SingleWriter = false,
                }
            );
        }
    }

    // Signals queued and not yet drained.
    internal int Pending => Volatile.Read(ref _pending);

    // Completes a read when a flush is due early.
    internal ChannelReader<bool> Wake => _wake.Reader;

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
        SecuritySignal clean = Sanitize(
            signal.Drill && signal.DrillRunId is null
                ? signal with
                {
                    Drill = false,
                }
                : signal
        );
        if (!_queues[(int)clean.Severity].Writer.TryWrite(clean))
        {
            Dropped(clean.Severity, "full");
            return false;
        }
        DetectionTelemetry.Signals.Add(
            1,
            new KeyValuePair<string, object?>("severity", Name(clean.Severity)),
            new KeyValuePair<string, object?>("rule", RuleTag(clean.Rule))
        );
        if (Interlocked.Increment(ref _pending) >= FlushThreshold)
        {
            _wake.Writer.TryWrite(true);
        }
        return true;
    }

    // Moves up to max queued signals into the list, highest severity first.
    internal int Drain(List<SecuritySignal> into, int max)
    {
        int moved = 0;
        foreach (SecuritySeverity severity in DrainOrder)
        {
            ChannelReader<SecuritySignal> reader = _queues[
                (int)severity
            ].Reader;
            while (into.Count < max && reader.TryRead(out SecuritySignal? next))
            {
                into.Add(next);
                moved++;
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
}
