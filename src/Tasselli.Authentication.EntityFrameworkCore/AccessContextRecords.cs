using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Fabricators.Authentication.EntityFrameworkCore;

/// <summary>
/// Client data of one authentication_audit row, written in the same
/// transaction and deleted at its own retention or on erasure; the event row
/// stays.
/// </summary>
public sealed class AuthenticationAccessContextRecord
{
    public Guid AuditId { get; set; }
    public string? AccountKey { get; set; }
    public Guid? SessionId { get; set; }
    public long OccurredUtcTicks { get; set; }
    public string ProtectedContext { get; set; } = "";

    // SHA-256 over a random salt kept only inside ProtectedContext, so it
    // cannot be brute-forced back to an address once the row is gone.
    public string Commitment { get; set; } = "";
    public long ExpiresUtcTicks { get; set; }
}

public sealed class AuthenticationAccessContextConfiguration(
    string? schema = null
) : IEntityTypeConfiguration<AuthenticationAccessContextRecord>
{
    public void Configure(
        EntityTypeBuilder<AuthenticationAccessContextRecord> builder
    )
    {
        builder.ToTable("authentication_access_context", schema);
        builder.HasKey(row => row.AuditId);
        builder.Property(row => row.AuditId).ValueGeneratedNever();
        builder.Property(row => row.AccountKey).HasMaxLength(64);
        builder
            .Property(row => row.ProtectedContext)
            .IsRequired()
            .HasMaxLength(8192);
        builder.Property(row => row.Commitment).IsRequired().HasMaxLength(64);
        builder.HasIndex(row => new { row.AccountKey, row.OccurredUtcTicks });
        builder.HasIndex(row => row.ExpiresUtcTicks);
    }
}

/// <summary>The protected payload: the row's event id binds it to its row.</summary>
internal sealed record StoredAccessContext(
    Guid AuditId,
    string Salt,
    SessionLoginInformation Client
)
{
    public override string ToString() => "[stored access context]";
}

/// <summary>
/// SHA-256("fab-audit/1/client" || salt || canonical context), lowercase hex.
/// Canonical context, in order: IpAddress, UserAgent, DeviceName,
/// ClientVersion, then one presence byte for Location and, when present,
/// Latitude, Longitude, AccuracyMeters (IEEE 754 binary64 big-endian),
/// CapturedAt (UTC ticks, 8 bytes big-endian), ConsentReported (one byte,
/// 0x00 or 0x01) and ConsentReference. Strings are UTF-8 with a 4-byte
/// big-endian byte length; null is 0xFFFFFFFF.
/// </summary>
internal static class AccessContextCommitment
{
    internal const int SaltLength = 32;

    // Frozen pre-rename format label: never change it.
    private static readonly byte[] Prefix = Encoding.ASCII.GetBytes(
        "fab-audit/1/client"
    );

    internal static string Compute(
        ReadOnlySpan<byte> salt,
        SessionLoginInformation client
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        if (salt.Length != SaltLength)
        {
            throw new ArgumentException(
                "The salt must be 32 bytes.",
                nameof(salt)
            );
        }
        using var buffer = new MemoryStream();
        buffer.Write(Prefix);
        buffer.Write(salt);
        Text(buffer, client.IpAddress);
        Text(buffer, client.UserAgent);
        Text(buffer, client.DeviceName);
        Text(buffer, client.ClientVersion);
        if (client.Location is { } location)
        {
            buffer.WriteByte(1);
            Number(buffer, location.Latitude);
            Number(buffer, location.Longitude);
            Number(buffer, location.AccuracyMeters);
            Span<byte> ticks = stackalloc byte[8];
            BinaryPrimitives.WriteInt64BigEndian(
                ticks,
                location.CapturedAt.UtcTicks
            );
            buffer.Write(ticks);
            buffer.WriteByte(location.ConsentReported ? (byte)1 : (byte)0);
            Text(buffer, location.ConsentReference);
        }
        else
        {
            buffer.WriteByte(0);
        }
        return Convert.ToHexStringLower(SHA256.HashData(buffer.ToArray()));
    }

    private static void Text(MemoryStream buffer, string? value)
    {
        Span<byte> length = stackalloc byte[4];
        if (value is null)
        {
            BinaryPrimitives.WriteUInt32BigEndian(length, uint.MaxValue);
            buffer.Write(length);
            return;
        }
        byte[] bytes = new UTF8Encoding(false, true).GetBytes(value);
        BinaryPrimitives.WriteInt32BigEndian(length, bytes.Length);
        buffer.Write(length);
        buffer.Write(bytes);
    }

    private static void Number(MemoryStream buffer, double value)
    {
        Span<byte> bytes = stackalloc byte[8];
        BinaryPrimitives.WriteDoubleBigEndian(bytes, value == 0 ? 0d : value);
        buffer.Write(bytes);
    }
}
