namespace Tasselli.Application.Usage;

/// <summary>One stored usage entry, as the store keeps it. ToString is redacted.</summary>
public sealed record UsageRow(
    UsageKind Kind,
    string ItemId,
    double Score,
    double Rank,
    int RankHalfLifeSeconds,
    long CountedUtcTicks,
    long LastUsedUtcTicks
)
{
    public override string ToString() => "[usage row]";
}

/// <summary>The new values of a counted use. ToString is redacted.</summary>
public sealed record UsageCount(
    double Score,
    double Rank,
    int RankHalfLifeSeconds,
    long CountedUtcTicks
)
{
    public override string ToString() => "[usage count]";
}

/// <summary>The order of a list: by rank, most used first, or by last use, most recent first.</summary>
public enum UsageOrder
{
    Rank = 0,
    LastUsed = 1,
}

/// <summary>What one sweep pass removed.</summary>
public readonly record struct UsageSweepResult(int Expired, int OptedOut);

/// <summary>
/// The shared store of usage rows. Every method that takes a subject key and a
/// scope key touches only the rows of that subject in that scope. A host may
/// supply its own shared store; the EF store and the memory store ship with
/// Tasselli.
/// </summary>
public interface IUsageStore
{
    /// <summary>The rows of the subject in the scope for the keys (at most 32).</summary>
    Task<IReadOnlyList<UsageRow>> ReadAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Sets the last use and, when count is not null, the counted values of
    /// the row, if its counted instant still equals expectedCountedUtcTicks.
    /// False when no row matched: a concurrent write won.
    /// </summary>
    Task<bool> UpdateAsync(
        string subjectKey,
        string scopeKey,
        UsageKey key,
        long expectedCountedUtcTicks,
        UsageCount? count,
        long lastUsedUtcTicks,
        CancellationToken cancellationToken = default
    );

    /// <summary>Inserts the row. False when a row with that key exists (a concurrent insert won); other failures throw.</summary>
    Task<bool> InsertAsync(
        string subjectKey,
        string scopeKey,
        string tenantKey,
        UsageRow row,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// When the subject holds more than maximumEntries rows in the scope,
    /// deletes up to 32 of the lowest-ranked rows beyond the cap, each only
    /// while at least maximumEntries rows rank above it, so concurrent trims
    /// never go below the cap; returns the rows deleted. A delete the database
    /// refuses, for example a deadlock victim, returns 0: the next insert trims.
    /// </summary>
    Task<int> TrimAsync(
        string subjectKey,
        string scopeKey,
        int maximumEntries,
        CancellationToken cancellationToken = default
    );

    /// <summary>skip and take rows of the subject in the scope, optionally of one kind, in the order given.</summary>
    Task<IReadOnlyList<UsageRow>> ListAsync(
        string subjectKey,
        string scopeKey,
        UsageKind? kind,
        UsageOrder order,
        int skip,
        int take,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the subject's rows for the keys in the scope.</summary>
    Task RemoveAsync(
        string subjectKey,
        string scopeKey,
        IReadOnlyList<UsageKey> keys,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes all the subject's rows in the scope.</summary>
    Task RemoveScopeAsync(
        string subjectKey,
        string scopeKey,
        CancellationToken cancellationToken = default
    );

    /// <summary>Deletes the subject's rows in every scope; returns the rows deleted.</summary>
    Task<int> RemoveSubjectAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the rows of every subject in the tenant, in batches of up to
    /// 500 subject keys. A host that deletes a tenant calls it; Tasselli has
    /// no tenant erasure.
    /// </summary>
    Task<int> RemoveTenantAsync(
        string tenant,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes the item from every subject's memory in the tenant: a product
    /// that erases a third party's record calls it. It filters on the tenant
    /// and not on the scope, and never reaches another tenant.
    /// </summary>
    Task<int> RemoveItemAsync(
        string tenant,
        UsageKind kind,
        string itemId,
        CancellationToken cancellationToken = default
    );

    /// <summary>True when the subject has an opt-out row.</summary>
    Task<bool> GetOptOutAsync(
        string subjectKey,
        CancellationToken cancellationToken = default
    );

    /// <summary>Inserts the subject's opt-out row (idempotent), or deletes it.</summary>
    Task SetOptOutAsync(
        string subjectKey,
        bool optedOut,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Deletes rows last used at or before the cutoff and every row of a
    /// subject with an opt-out row, in at most maximumBatches batches of up
    /// to 500 subject keys.
    /// </summary>
    Task<UsageSweepResult> SweepAsync(
        DateTimeOffset cutoff,
        int maximumBatches,
        CancellationToken cancellationToken = default
    );

    /// <summary>
    /// Recomputes the rank of rows whose half-life differs from the given
    /// one, in at most maximumBatches batches of up to 500 subject keys;
    /// returns the rows updated.
    /// </summary>
    Task<int> RebuildRanksAsync(
        int halfLifeSeconds,
        int maximumBatches,
        CancellationToken cancellationToken = default
    );
}
