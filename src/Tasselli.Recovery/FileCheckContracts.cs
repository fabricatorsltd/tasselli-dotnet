namespace Tasselli.Recovery;

/// <summary>
/// The file keys that the rows of the product reference. The check calls
/// ReferencedAsync while ListAsync is still being read, so both cannot share
/// one DbContext: take each from an IDbContextFactory.
/// </summary>
public interface IFileReferences
{
    /// <summary>Every referenced key, read as a stream in any order. A key listed twice can be counted and reported twice.</summary>
    IAsyncEnumerable<string> ListAsync(CancellationToken cancellationToken);

    /// <summary>The ones of these keys, at most 500, that a row references now. They are compared as the set compares them.</summary>
    ValueTask<IReadOnlySet<string>> ReferencedAsync(
        IReadOnlyList<string> keys,
        CancellationToken cancellationToken
    );
}

/// <summary>The files in the storage of the product.</summary>
public interface IFileInventory
{
    /// <summary>Every stored file, read as a stream in any order.</summary>
    IAsyncEnumerable<StoredFile> ListAsync(CancellationToken cancellationToken);

    /// <summary>Whether the file of this key is stored now. Called for several keys at the same time, also while ListAsync is being read.</summary>
    ValueTask<bool> ExistsAsync(
        string key,
        CancellationToken cancellationToken
    );
}

/// <summary>One file in the storage.</summary>
/// <param name="Key">Its key, as the rows reference it.</param>
/// <param name="LastModified">When it was last written.</param>
public sealed record StoredFile(string Key, DateTimeOffset LastModified);

/// <summary>Compares the files that the product references with the files that its storage holds. It reads and never deletes.</summary>
public interface IFileCheck
{
    /// <summary>Passes each missing or unused file to onFound, one call at a time, and returns the counts. An exception of onFound or of the product ends the check.</summary>
    Task<FileCheckReport> RunAsync(
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        CancellationToken cancellationToken = default
    );
}

/// <summary>What is wrong with a file.</summary>
public enum FileFindingKind
{
    /// <summary>A row references it and the storage does not hold it.</summary>
    Missing = 0,

    /// <summary>The storage holds it and no row references it. After a restore of the database alone it can be the only copy of something newer.</summary>
    Unused = 1,
}

/// <summary>One missing or unused file.</summary>
/// <param name="Kind">What is wrong with it.</param>
/// <param name="Key">Its key.</param>
public sealed record FileFinding(FileFindingKind Kind, string Key);

/// <summary>The counts of a check.</summary>
/// <param name="Referenced">The keys that the references listed.</param>
/// <param name="Stored">The files that the storage listed, young ones included.</param>
/// <param name="Missing">The findings of referenced files that are not stored.</param>
/// <param name="Unused">The findings of stored files that no row references.</param>
public sealed record FileCheckReport(
    long Referenced,
    long Stored,
    long Missing,
    long Unused
);

/// <summary>Settings of the file check.</summary>
public sealed class FileCheckOptions
{
    /// <summary>A stored file counts as unused only when it is older than this at the start of the check, because an upload can finish before its row is committed; 24 hours by default, 0 or more.</summary>
    public TimeSpan GracePeriod { get; set; } = TimeSpan.FromHours(24);

    /// <summary>How many calls to IFileInventory.ExistsAsync run at the same time; 8 by default, 1 or more.</summary>
    public int Parallelism { get; set; } = 8;
}
