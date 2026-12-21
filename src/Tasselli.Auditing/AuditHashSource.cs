using Tasselli.Application.Auditing;

namespace Tasselli.Auditing;

// A chain source that also reads sealed items without their Content, for the
// walks that compare hashes only: a checkpoint and a verification. Every
// content hash is still recomputed from the stored columns.
internal interface IAuditHashSource
{
    IAsyncEnumerable<AuditChainItem> ReadSealedHashesAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    );
}

internal static class AuditHashSource
{
    // A source a caller supplies answers through its public read.
    public static IAsyncEnumerable<AuditChainItem> ReadHashesAsync(
        this IAuditChainSource source,
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    ) =>
        source is IAuditHashSource hashes
            ? hashes.ReadSealedHashesAsync(
                chainId,
                fromSequence,
                toSequence,
                cancellationToken
            )
            : source.ReadSealedAsync(
                chainId,
                fromSequence,
                toSequence,
                cancellationToken
            );
}
