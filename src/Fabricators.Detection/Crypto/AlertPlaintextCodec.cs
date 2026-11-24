using Fabricators.Application.Security.Detection;

namespace Fabricators.Detection.Crypto;

// The alert plaintext of a delivery row: exactly 4,096 bytes. Layout, in
// the encoding of SignalPlaintextCodec:
//   byte 1 (format version), byte flags (1 update, 2 drill, 4 run id),
//   byte severity, Id (16), FirstSeenAt and LastSeenAt UTC ticks (int64
//   each), Count (int32, not negative), DrillRunId (16, zero when absent),
//   then Rule, PlacementKey, SourceAddress and Detail, then zero padding.
// Maximum UTF-8 bytes: Rule 64, PlacementKey 128, SourceAddress 64,
// Detail 400; the worst case is 719 bytes.
internal sealed class AlertPlaintextCodec : IAlertPlaintextCodec
{
    public const int Size = DetectionCrypto.DeliveryPlaintextBytes;

    private const byte Version = 1;
    private const byte UpdateFlag = 1;
    private const byte DrillFlag = 2;
    private const byte RunFlag = 4;

    public byte[] Encode(SecurityAlert alert)
    {
        ArgumentNullException.ThrowIfNull(alert);
        if (string.IsNullOrEmpty(alert.Rule))
        {
            throw new ArgumentException("The alert has no rule.");
        }
        if (!Enum.IsDefined(alert.Severity) || alert.Count < 0)
        {
            throw new ArgumentException(
                "The alert severity or count is out of range."
            );
        }
        var writer = new PlaintextWriter(Size);
        writer.Byte(Version);
        writer.Byte(
            (byte)(
                (alert.Update ? UpdateFlag : 0)
                | (alert.Drill ? DrillFlag : 0)
                | (alert.DrillRunId is null ? 0 : RunFlag)
            )
        );
        writer.Byte((byte)alert.Severity);
        writer.Guid(alert.Id);
        writer.Int64(alert.FirstSeenAt.UtcTicks);
        writer.Int64(alert.LastSeenAt.UtcTicks);
        writer.Int32(alert.Count);
        writer.Guid(alert.DrillRunId ?? Guid.Empty);
        writer.Text(alert.Rule, SignalPlaintextCodec.RuleBytes, "Rule");
        writer.Text(
            alert.PlacementKey,
            SignalPlaintextCodec.PlacementBytes,
            "PlacementKey"
        );
        writer.Text(
            alert.SourceAddress,
            SignalPlaintextCodec.SourceBytes,
            "SourceAddress"
        );
        writer.Text(alert.Detail, SignalPlaintextCodec.DetailBytes, "Detail");
        return writer.Padded;
    }

    public SecurityAlert Decode(ReadOnlySpan<byte> plaintext)
    {
        var reader = new PlaintextReader(plaintext, Size, Version);
        byte flags = reader.Byte();
        var severity = (SecuritySeverity)reader.Byte();
        Guid id = reader.Guid();
        long first = reader.Int64();
        long last = reader.Int64();
        int count = reader.Int32();
        Guid run = reader.Guid();
        string rule = reader.Text(SignalPlaintextCodec.RuleBytes)
            ?? throw PlaintextReader.Malformed();
        string? placement = reader.Text(SignalPlaintextCodec.PlacementBytes);
        string? source = reader.Text(SignalPlaintextCodec.SourceBytes);
        string? detail = reader.Text(SignalPlaintextCodec.DetailBytes);
        reader.End();
        if (
            !Enum.IsDefined(severity)
            || count < 0
            || (flags & ~(UpdateFlag | DrillFlag | RunFlag)) != 0
        )
        {
            throw PlaintextReader.Malformed();
        }
        return new SecurityAlert(
            id,
            rule,
            severity,
            PlaintextReader.Utc(first),
            PlaintextReader.Utc(last),
            count
        )
        {
            Update = (flags & UpdateFlag) != 0,
            PlacementKey = placement,
            SourceAddress = source,
            Detail = detail,
            Drill = (flags & DrillFlag) != 0,
            DrillRunId = (flags & RunFlag) != 0 ? run : null,
        };
    }
}
