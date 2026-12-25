using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

// A chain with entries to seal and when the oldest of them was recorded; null
// when its source does not say.
internal readonly record struct AuditPendingChain(
    string ChainId,
    long? OldestUtcTicks
);

// The entries of one chain to seal and when the oldest of them was recorded;
// null when there is none.
internal readonly record struct AuditPendingCount(
    long Entries,
    long? OldestUtcTicks
);

// A chain source that dates its pending chains, oldest first, from the query
// that lists them, and counts the same rows of one chain.
internal interface IAuditPendingSource
{
    Task<IReadOnlyList<AuditPendingChain>> ListPendingAsync(
        int limit,
        IReadOnlyCollection<string> excluded,
        CancellationToken cancellationToken
    );

    Task<AuditPendingCount> CountPendingAsync(
        string chainId,
        CancellationToken cancellationToken
    );
}

internal static class AuditPendingSource
{
    // A source a caller supplies answers through its public list.
    public static async Task<IReadOnlyList<AuditPendingChain>> ListPendingAsync(
        this IAuditChainSource source,
        int limit,
        CancellationToken cancellationToken
    ) =>
        source is IAuditPendingSource dated
            ? await dated.ListPendingAsync(limit, [], cancellationToken)
            :
            [
                .. (
                    await source.ListPendingChainsAsync(
                        limit,
                        cancellationToken
                    )
                ).Select(chain => new AuditPendingChain(chain, null)),
            ];

    // Null for a source a caller supplies: nothing public counts them.
    public static async Task<AuditPendingCount?> CountPendingAsync(
        this IAuditChainSource source,
        string chainId,
        CancellationToken cancellationToken
    ) =>
        source is IAuditPendingSource pending
            ? await pending.CountPendingAsync(chainId, cancellationToken)
            : null;
}
