using System.Text.RegularExpressions;
using Tasselli.Kernel.Common;

namespace Tasselli.Application.Security.ActionLimits;

/// <summary>
/// At most Max acquisitions per sliding Window for one partition. Name and
/// Window identify the limit, so 3 per hour and 20 per day on the same
/// partition are separate keys. Adapters store only a digest of Partition.
/// </summary>
public sealed record ActionLimitKey(
    string Name,
    string Partition,
    TimeSpan Window,
    int Max
)
{
    public override string ToString() => "[action limit " + Name + "]";
}

public interface IActionLimiter
{
    /// <summary>
    /// All keys or none: on success each key records one acquisition at now;
    /// otherwise no acquisition is recorded and the failure is a
    /// RetryAfterError.
    /// </summary>
    Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );
}

/// <summary>
/// The same limits as IActionLimiter, each call in its own transaction,
/// committed before the caller continues. An action that fails later still
/// counts, unless the caller releases it.
/// </summary>
public interface ICommittedActionLimiter
{
    /// <summary>All keys or none; a full key fails with a RetryAfterError.</summary>
    Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>Removes one acquisition made at acquiredAt from each key, in its own committed transaction; a key without one is unchanged.</summary>
    Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken = default
    );
}

public static partial class ActionLimits
{
    public const string ErrorCode = "ActionLimit.Exceeded";
    public const int MaximumKeys = 8;
    public const int MaximumNameLength = 64;
    public const int MaximumPartitionLength = 256;
    public const int MaximumPerWindow = 1000;
    public static readonly TimeSpan MinimumWindow = TimeSpan.FromSeconds(1);
    public static readonly TimeSpan MaximumWindow = TimeSpan.FromDays(366);

    /// <summary>Rejects empty, oversized, duplicate or out-of-range keys.</summary>
    public static void Validate(IReadOnlyList<ActionLimitKey> keys)
    {
        ArgumentNullException.ThrowIfNull(keys);
        if (keys.Count is 0 or > MaximumKeys)
        {
            throw new ArgumentException(
                "Pass between 1 and 8 action limit keys.",
                nameof(keys)
            );
        }
        foreach (ActionLimitKey key in keys)
        {
            if (
                key is null
                || key.Name is null
                || !NameFormat().IsMatch(key.Name)
                || string.IsNullOrEmpty(key.Partition)
                || key.Partition.Length > MaximumPartitionLength
                || key.Partition.Any(char.IsControl)
                || key.Window < MinimumWindow
                || key.Window > MaximumWindow
                || key.Max is < 1 or > MaximumPerWindow
            )
            {
                throw new ArgumentException(
                    "Invalid action limit key.",
                    nameof(keys)
                );
            }
        }
        if (
            keys.Select(key => (key.Name, key.Partition, key.Window))
                .Distinct()
                .Count() != keys.Count
        )
        {
            throw new ArgumentException(
                "Duplicate action limit key.",
                nameof(keys)
            );
        }
    }

    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]{0,63}\\z")]
    private static partial Regex NameFormat();
}
