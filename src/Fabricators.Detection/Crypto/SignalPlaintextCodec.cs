using System.Buffers.Binary;
using System.Text;
using Fabricators.Application.Security.Detection;

namespace Fabricators.Detection.Crypto;

// The signal plaintext: exactly 1,024 bytes whatever the rule, severity or
// field lengths, so a sealed row's size says nothing about its content.
// Binary, not JSON: escaping would make the worst case unbounded. Layout:
//   byte 1 (format version), byte flags (1 drill, 2 decoy id, 4 run id),
//   byte severity, Id (16), OccurredAt UTC ticks (int64),
//   DecoyEntryId (16, zero when absent), DrillRunId (16, zero when absent),
//   then Rule, PlacementKey, SourcePartition, SubjectKey, ActorKey and
//   Detail, each a 2-byte big-endian length (0xFFFF for null) and strict
//   UTF-8, then zero padding.
// Maximum UTF-8 bytes per field: Rule 64, PlacementKey 128,
// SourcePartition 64, SubjectKey 128, ActorKey 128, Detail 400; the worst
// case is 983 bytes. A longer field is refused, never truncated.
internal sealed class SignalPlaintextCodec : ISignalPlaintextCodec
{
    public const int Size = DetectionCrypto.SignalPlaintextBytes;
    public const int RuleBytes = 64;
    public const int PlacementBytes = 128;
    public const int SourceBytes = 64;
    public const int SubjectBytes = 128;
    public const int ActorBytes = 128;
    public const int DetailBytes = 400;

    private const byte Version = 1;
    private const byte DrillFlag = 1;
    private const byte DecoyFlag = 2;
    private const byte RunFlag = 4;

    public byte[] Encode(SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(signal);
        if (string.IsNullOrEmpty(signal.Rule))
        {
            throw new ArgumentException("The signal has no rule.");
        }
        if (!Enum.IsDefined(signal.Severity))
        {
            throw new ArgumentException("The signal severity is unknown.");
        }
        var writer = new PlaintextWriter(Size);
        writer.Byte(Version);
        writer.Byte(
            (byte)(
                (signal.Drill ? DrillFlag : 0)
                | (signal.DecoyEntryId is null ? 0 : DecoyFlag)
                | (signal.DrillRunId is null ? 0 : RunFlag)
            )
        );
        writer.Byte((byte)signal.Severity);
        writer.Guid(signal.Id);
        writer.Int64(signal.OccurredAt.UtcTicks);
        writer.Guid(signal.DecoyEntryId ?? Guid.Empty);
        writer.Guid(signal.DrillRunId ?? Guid.Empty);
        writer.Text(signal.Rule, RuleBytes, "Rule");
        writer.Text(signal.PlacementKey, PlacementBytes, "PlacementKey");
        writer.Text(signal.SourcePartition, SourceBytes, "SourcePartition");
        writer.Text(signal.SubjectKey, SubjectBytes, "SubjectKey");
        writer.Text(signal.ActorKey, ActorBytes, "ActorKey");
        writer.Text(signal.Detail, DetailBytes, "Detail");
        return writer.Padded;
    }

    public SecuritySignal Decode(ReadOnlySpan<byte> plaintext)
    {
        var reader = new PlaintextReader(plaintext, Size, Version);
        byte flags = reader.Byte();
        var severity = (SecuritySeverity)reader.Byte();
        Guid id = reader.Guid();
        long ticks = reader.Int64();
        Guid decoy = reader.Guid();
        Guid run = reader.Guid();
        string rule = reader.Text(RuleBytes)
            ?? throw PlaintextReader.Malformed();
        string? placement = reader.Text(PlacementBytes);
        string? source = reader.Text(SourceBytes);
        string? subject = reader.Text(SubjectBytes);
        string? actor = reader.Text(ActorBytes);
        string? detail = reader.Text(DetailBytes);
        reader.End();
        if (
            !Enum.IsDefined(severity)
            || (flags & ~(DrillFlag | DecoyFlag | RunFlag)) != 0
        )
        {
            throw PlaintextReader.Malformed();
        }
        return new SecuritySignal(
            id,
            rule,
            severity,
            PlaintextReader.Utc(ticks)
        )
        {
            PlacementKey = placement,
            SourcePartition = source,
            SubjectKey = subject,
            ActorKey = actor,
            DecoyEntryId = (flags & DecoyFlag) != 0 ? decoy : null,
            Detail = detail,
            Drill = (flags & DrillFlag) != 0,
            DrillRunId = (flags & RunFlag) != 0 ? run : null,
        };
    }
}

// Writes the fixed-size binary plaintexts of the codecs.
internal sealed class PlaintextWriter(int size)
{
    private int _position;

    public byte[] Padded { get; } = new byte[size];

    public void Byte(byte value) => Span(1)[0] = value;

    public void Int32(int value) =>
        BinaryPrimitives.WriteInt32BigEndian(Span(4), value);

    public void Int64(long value) =>
        BinaryPrimitives.WriteInt64BigEndian(Span(8), value);

    public void Guid(Guid value) =>
        value.TryWriteBytes(Span(16), bigEndian: true, out _);

    // The message names the field, never its value.
    public void Text(string? value, int maximumBytes, string field)
    {
        if (value is null)
        {
            BinaryPrimitives.WriteUInt16BigEndian(Span(2), ushort.MaxValue);
            return;
        }
        byte[] bytes;
        try
        {
            bytes = CryptoFields.Utf8(value);
        }
        catch (ArgumentException)
        {
            throw new ArgumentException(field + " is not valid UTF-16.");
        }
        if (bytes.Length > maximumBytes)
        {
            throw new ArgumentException(
                field + " exceeds " + maximumBytes + " UTF-8 bytes."
            );
        }
        BinaryPrimitives.WriteUInt16BigEndian(Span(2), (ushort)bytes.Length);
        bytes.CopyTo(Span(bytes.Length));
    }

    private Span<byte> Span(int length)
    {
        Span<byte> span = Padded.AsSpan(_position, length);
        _position += length;
        return span;
    }
}

// Reads the binary plaintexts; any deviation from the layout is malformed.
internal ref struct PlaintextReader
{
    private readonly ReadOnlySpan<byte> _plaintext;
    private int _position;

    public PlaintextReader(ReadOnlySpan<byte> plaintext, int size, byte version)
    {
        if (plaintext.Length != size || plaintext[0] != version)
        {
            throw Malformed();
        }
        _plaintext = plaintext;
        _position = 1;
    }

    public static FormatException Malformed() =>
        new("The plaintext is malformed.");

    public static DateTimeOffset Utc(long ticks) =>
        ticks is >= 0 and <= 3_155_378_975_999_999_999
            ? new DateTimeOffset(ticks, TimeSpan.Zero)
            : throw Malformed();

    public byte Byte() => Span(1)[0];

    public int Int32() => BinaryPrimitives.ReadInt32BigEndian(Span(4));

    public long Int64() => BinaryPrimitives.ReadInt64BigEndian(Span(8));

    public Guid Guid() => new(Span(16), bigEndian: true);

    public string? Text(int maximumBytes)
    {
        ushort length = BinaryPrimitives.ReadUInt16BigEndian(Span(2));
        if (length == ushort.MaxValue)
        {
            return null;
        }
        if (length > maximumBytes)
        {
            throw Malformed();
        }
        try
        {
            return CryptoFields.StrictUtf8.GetString(Span(length));
        }
        catch (DecoderFallbackException)
        {
            throw Malformed();
        }
    }

    // The padding is all zero.
    public readonly void End()
    {
        if (_plaintext[_position..].ContainsAnyExcept((byte)0))
        {
            throw Malformed();
        }
    }

    private ReadOnlySpan<byte> Span(int length)
    {
        if (length > _plaintext.Length - _position)
        {
            throw Malformed();
        }
        ReadOnlySpan<byte> span = _plaintext.Slice(_position, length);
        _position += length;
        return span;
    }
}
