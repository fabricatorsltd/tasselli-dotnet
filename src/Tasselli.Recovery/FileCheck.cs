using Microsoft.Extensions.Options;

namespace Tasselli.Recovery;

// One batch in memory, whatever the number of files. The product can change
// rows and files meanwhile, so a finding is confirmed before it is reported,
// and the references are asked last: a product that deletes a row and then its
// file is never told that the file is missing. Keys are never logged.
internal sealed class FileCheck(
    IFileReferences references,
    IFileInventory inventory,
    IOptions<FileCheckOptions> options,
    TimeProvider clock
) : IFileCheck
{
    private const int BatchSize = 500;

    // Read here: the command that runs the check may not start the host.
    private readonly FileCheckOptions _options = options.Value;

    public async Task<FileCheckReport> RunAsync(
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(onFound);
        DateTimeOffset started = clock.GetUtcNow();
        long referenced = 0;
        long stored = 0;
        long missing = 0;
        long unused = 0;
        // A key that several rows reference is reported once in its batch.
        var batch = new HashSet<string>(BatchSize, StringComparer.Ordinal);
        await foreach (string key in references.ListAsync(cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            referenced++;
            if (batch.Add(key) && batch.Count == BatchSize)
            {
                missing += await MissingAsync(
                    [.. batch],
                    onFound,
                    cancellationToken
                );
                batch.Clear();
            }
        }
        missing += await MissingAsync([.. batch], onFound, cancellationToken);
        batch.Clear();
        await foreach (
            StoredFile file in inventory.ListAsync(cancellationToken)
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            stored++;
            if (
                started - file.LastModified > _options.GracePeriod
                && batch.Add(file.Key)
                && batch.Count == BatchSize
            )
            {
                unused += await UnusedAsync(
                    [.. batch],
                    onFound,
                    cancellationToken
                );
                batch.Clear();
            }
        }
        unused += await UnusedAsync([.. batch], onFound, cancellationToken);
        return new(referenced, stored, missing, unused);
    }

    private static async Task<int> ReportAsync(
        FileFindingKind kind,
        IEnumerable<string> keys,
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken
    )
    {
        int reported = 0;
        foreach (string key in keys)
        {
            cancellationToken.ThrowIfCancellationRequested();
            await onFound(new(kind, key), cancellationToken);
            reported++;
        }
        return reported;
    }

    private async Task<int> MissingAsync(
        string[] keys,
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken
    )
    {
        // Twice: the file of a row that was committed first can arrive late.
        string[] gone = await StoredAsync(keys, false, cancellationToken);
        gone = await StoredAsync(gone, false, cancellationToken);
        if (gone.Length == 0)
        {
            return 0;
        }
        IReadOnlySet<string> still = await references.ReferencedAsync(
            gone,
            cancellationToken
        );
        return await ReportAsync(
            FileFindingKind.Missing,
            gone.Where(still.Contains),
            onFound,
            cancellationToken
        );
    }

    // The keys that the storage holds, or does not hold, in their order.
    private async Task<string[]> StoredAsync(
        string[] keys,
        bool stored,
        CancellationToken cancellationToken
    )
    {
        bool[] found = new bool[keys.Length];
        await Parallel.ForEachAsync(
            Enumerable.Range(0, keys.Length),
            new ParallelOptions
            {
                MaxDegreeOfParallelism = _options.Parallelism,
                CancellationToken = cancellationToken,
            },
            async (i, token) =>
                found[i] = await inventory.ExistsAsync(keys[i], token)
        );
        return [.. keys.Where((_, i) => found[i] == stored)];
    }

    private async Task<int> UnusedAsync(
        string[] keys,
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken
    )
    {
        if (keys.Length == 0)
        {
            return 0;
        }
        IReadOnlySet<string> used = await references.ReferencedAsync(
            keys,
            cancellationToken
        );
        // The file can be deleted, or referenced again, since it was listed.
        string[] present = await StoredAsync(
            [.. keys.Where(key => !used.Contains(key))],
            true,
            cancellationToken
        );
        if (present.Length == 0)
        {
            return 0;
        }
        used = await references.ReferencedAsync(present, cancellationToken);
        return await ReportAsync(
            FileFindingKind.Unused,
            present.Where(key => !used.Contains(key)),
            onFound,
            cancellationToken
        );
    }
}
