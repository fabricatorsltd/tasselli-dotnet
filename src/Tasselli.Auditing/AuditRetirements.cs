using System.Buffers.Text;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

/// <summary>
/// Reads the time a host's anchor format attests for a retirement receipt.
/// Inside an export bundle only such a receipt proves RetiredUtcTicks; the
/// event and its seal travel as plain fields that whoever prepares the
/// bundle could choose.
/// </summary>
public interface IAuditReceiptTime
{
    /// <summary>
    /// The time the retirement's ExternalReceipt attests for this very
    /// retirement, or null when the receipt is missing, unparsable or does
    /// not cover it.
    /// </summary>
    DateTimeOffset? ReceiptTime(AuditRetirement retirement);
}

/// <summary>Retention classes and retirement signatures.</summary>
public static class AuditRetirements
{
    /// <summary>The inspection format of an Audit.Retired event.</summary>
    public const string Format = "retire";

    /// <summary>
    /// The retention class a chain id names: the segment after the company
    /// key in s{Index}.c-{company}.{class}; "" for a prefixed company
    /// partition without one and for every unprefixed partition; null for a
    /// prefixed partition that breaks the company grammar (index without
    /// sign or leading zero, company key [a-z0-9_-]{1,64}, class
    /// [a-z][a-z0-9_-]{0,15}), which no writer accepts. The class is part of
    /// the chain id, which every checkpoint and retirement signs.
    /// </summary>
    public static string? RetentionClass(string? chainId)
    {
        if (!AuditChains.TryParse(chainId, out _, out string partition))
        {
            return null;
        }
        if (!AuditChainSources.NamesDatabase(partition))
        {
            return "";
        }
        if (!AuditChainSources.TryDatabaseIndex(partition, out _))
        {
            return null;
        }
        string rest = partition[
            (partition.IndexOf('.', StringComparison.Ordinal) + 1)..
        ];
        if (!rest.StartsWith("c-", StringComparison.Ordinal))
        {
            return null;
        }
        string[] segments = rest[2..].Split('.');
        if (segments.Length > 2 || !IsCompanyKey(segments[0]))
        {
            return null;
        }
        if (segments.Length == 1)
        {
            return "";
        }
        return IsClass(segments[1]) ? segments[1] : null;
    }

    /// <summary>
    /// True when a retention key valid at RetiredUtcTicks signed the
    /// retirement. Checkpoint keys must not be passed here.
    /// </summary>
    public static bool SignatureValid(
        AuditRetirement retirement,
        IReadOnlyList<AuditPublicKey> retentionKeys
    )
    {
        ArgumentNullException.ThrowIfNull(retirement);
        ArgumentNullException.ThrowIfNull(retentionKeys);
        if (
            retirement.RetiredUtcTicks < 0
            || retirement.RetiredUtcTicks > DateTimeOffset.MaxValue.UtcTicks
            || retirement.Algorithm != PemAuditCheckpointSigner.Es256
            || !AuditHashes.IsHash(retirement.ThroughChainHash)
            || retirement.ThroughSequence < 1
            || retirement.EntriesRetired < 1
            || retirement.EntriesRetired > retirement.ThroughSequence
        )
        {
            return false;
        }
        var retired = new DateTimeOffset(
            retirement.RetiredUtcTicks,
            TimeSpan.Zero
        );
        AuditPublicKey? key = retentionKeys.FirstOrDefault(item =>
            item.KeyId == retirement.KeyId
            && item.Algorithm == retirement.Algorithm
            && (item.ValidFrom is null || item.ValidFrom <= retired)
            && (item.ValidUntil is null || retired < item.ValidUntil)
        );
        if (key is null)
        {
            return false;
        }
        byte[] signature;
        try
        {
            signature = Base64Url.DecodeFromChars(retirement.Signature);
        }
        catch (FormatException)
        {
            return false;
        }
        return PemAuditCheckpointSigner.Verify(
            key.PublicKey,
            Payload(retirement, retirement.KeyId, retirement.Algorithm),
            signature
        );
    }

    internal static byte[] Payload(
        AuditRetirement retirement,
        string keyId,
        string algorithm
    ) =>
        AuditHashes.RetirementPayload(
            retirement.ChainId,
            retirement.ThroughSequence,
            retirement.ThroughChainHash,
            retirement.CheckpointId,
            retirement.CheckpointCreatedUtcTicks,
            retirement.RetiredUtcTicks,
            retirement.AccessEventId,
            retirement.EntriesRetired,
            keyId,
            algorithm
        );

    internal static bool IsRetentionClass(string value) => IsClass(value);

    private static bool IsCompanyKey(string value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'
        );

    private static bool IsClass(string value) =>
        value is { Length: >= 1 and <= 16 }
        && value[0] is >= 'a' and <= 'z'
        && value.All(item =>
            item is >= 'a' and <= 'z' or >= '0' and <= '9' or '_' or '-'
        );
}
