using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy;

// The source of the host. It is resolved at the first use: an interceptor of
// a context that it takes can need the router.
internal sealed class HostTenantSource(Func<ITenantDatabaseSource> resolve)
{
    private readonly Lazy<ITenantDatabaseSource> _source = new(resolve);

    public ITenantDatabaseSource Value => _source.Value;
}

// The host answered no list at all.
internal sealed class HostTenantListException(string message)
    : InvalidOperationException(message);

// What a list says of a tenant or of an index. LeftOut: a row that breaks a rule
// names it, so it is neither known nor unknown.
internal readonly record struct HostTenantMatch(
    TenantDatabaseEntry? Entry,
    bool LeftOut
);

// What one read listed. Number orders the reads by their start, and ReadAt is
// the start too: what changed later may be missing.
internal sealed class HostTenantSnapshot
{
    private readonly Dictionary<short, TenantDatabaseEntry> _byIndex;
    private readonly Dictionary<string, TenantDatabaseEntry> _byTenant;
    private readonly HashSet<short> _leftOutIndexes;
    private readonly HashSet<string> _leftOutTenants;

    public long Number { get; }

    public DateTimeOffset ReadAt { get; }

    /// <summary>The account database, then every tenant, a suspended one too.</summary>
    public IReadOnlyList<TenantDatabase> Databases { get; }

    /// <summary>
    /// What the rows left out name: each index that no tenant of the list has,
    /// and TenantDatabase.Unplaced for the rows without one.
    /// </summary>
    public IReadOnlyList<TenantDatabase> LeftOut { get; }

    public HostTenantSnapshot(
        long number,
        DateTimeOffset at,
        IReadOnlyCollection<TenantDatabaseEntry> entries,
        HashSet<short> leftOutIndexes,
        HashSet<string> leftOutTenants
    )
    {
        Number = number;
        ReadAt = at;
        _byIndex = entries.ToDictionary(entry => entry.Index);
        _byTenant = entries.ToDictionary(
            entry => entry.TenantId,
            StringComparer.Ordinal
        );
        Databases =
        [
            new(0),
            .. _byIndex.Keys.Order().Select(index => new TenantDatabase(index)),
        ];
        _leftOutIndexes = leftOutIndexes;
        _leftOutTenants = leftOutTenants;
        LeftOut =
        [
            .. leftOutIndexes
                .Order()
                .Select(index => new TenantDatabase(index) { LeftOut = true }),
        ];
    }

    // A tenant of the list comes first: a row left out can name it too.
    public HostTenantMatch Of(short index) =>
        _byIndex.TryGetValue(index, out TenantDatabaseEntry? entry)
            ? new(entry, false)
            : new(null, _leftOutIndexes.Contains(index));

    public HostTenantMatch Of(string tenantId) =>
        _byTenant.TryGetValue(tenantId, out TenantDatabaseEntry? entry)
            ? new(entry, false)
            : new(null, _leftOutTenants.Contains(tenantId));
}

// The list of the host's tenants that this process works with, and its reads.
// They follow the rules of the catalog (RFC 0017, Catalog).
internal sealed partial class HostTenantList : IDisposable
{
    /// <summary>The shortest gap between two extra reads of the process.</summary>
    internal static readonly TimeSpan ExtraGap = TimeSpan.FromSeconds(1);

    // The reads that may go on after their limit, on a database that hangs.
    private const int MaximumBehind = 4;

    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly HostTenantSource _source;
    private readonly TimeSpan _maximumStaleness;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;

    // Every tenant that had an index in this process, also after it left the
    // list: its rows and tokens still name the index.
    private readonly Dictionary<short, string> _owners = [];

    // The other way round, with the ids compared as in one list.
    private readonly Dictionary<string, short> _indexes = new(
        StringComparer.OrdinalIgnoreCase
    );
    private readonly CancellationToken _stopped;

    // Why rows of the last list are left out: each reason is logged once.
    private HashSet<string> _reasons = [];
    private volatile HostTenantSnapshot? _current;
    private Task<bool>? _extra;
    private DateTimeOffset? _extraAt;
    private bool _extraFailed;
    private long _started;
    private long _failed;
    private int _behind;

    public TimeSpan RefreshInterval { get; }

    /// <summary>The last list, however old it is; null before the first read.</summary>
    public HostTenantSnapshot? Last => _current;

    /// <summary>Whether a read that started after the last list failed.</summary>
    public bool LastReadFailed =>
        Volatile.Read(ref _failed) > (_current?.Number ?? 0);

    /// <summary>How long one read may take.</summary>
    internal TimeSpan ReadLimit { get; set; } = TimeSpan.FromSeconds(10);

    public HostTenantList(
        HostTenantSource source,
        TimeSpan refreshInterval,
        TimeSpan maximumStaleness,
        TimeProvider time,
        ILogger<HostTenantList> logger
    )
    {
        _source = source;
        RefreshInterval = refreshInterval;
        _maximumStaleness = maximumStaleness;
        _time = time;
        _logger = logger;
        _stopped = _stopping.Token;
    }

    /// <summary>The last list while it is young enough to work with.</summary>
    public HostTenantSnapshot? Usable() =>
        // A clock that was set back does not make a list younger.
        _current is { } snapshot
        && Age(snapshot) is var age
        && age >= TimeSpan.Zero
        && age <= _maximumStaleness
            ? snapshot
            : null;

    /// <summary>The time since a list was read.</summary>
    public TimeSpan Age(HostTenantSnapshot snapshot) =>
        _time.GetUtcNow() - snapshot.ReadAt;

    /// <summary>The tenant with this id; null when it is not in the list, and unavailable when its row is left out.</summary>
    public ValueTask<TenantDatabaseEntry?> FindAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        FindAsync(
            tenantId,
            static (snapshot, key) => snapshot.Of(key),
            cancellationToken
        );

    /// <summary>The tenant with this index; null when it is not in the list, and unavailable when its row is left out.</summary>
    public ValueTask<TenantDatabaseEntry?> FindAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        FindAsync(
            index,
            static (snapshot, key) => snapshot.Of(key),
            cancellationToken
        );

    /// <summary>A list to work with, from an extra read when the last one is too old.</summary>
    public async ValueTask<HostTenantSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    )
    {
        if (Usable() is { } snapshot)
        {
            return snapshot;
        }
        if (Extra() is { } read)
        {
            await read.WaitAsync(cancellationToken);
        }
        return Usable() ?? throw new TenantUnavailableException();
    }

    /// <summary>
    /// Reads the list now. The answer is what this read listed, also when a
    /// newer one replaced it as the last list meanwhile.
    /// </summary>
    public async Task<HostTenantSnapshot> ReadAsync(
        CancellationToken cancellationToken
    )
    {
        long number = Interlocked.Increment(ref _started);
        if (Volatile.Read(ref _behind) >= MaximumBehind)
        {
            LogBehind(_logger, MaximumBehind);
            Fail(number);
            throw new TenantUnavailableException();
        }
        DateTimeOffset at = _time.GetUtcNow();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            _stopped
        );
        limit.CancelAfter(ReadLimit);
        CancellationToken token = limit.Token;
        Task<IReadOnlyList<TenantDatabaseEntry>> rows = Detached(async () =>
            await _source.Value.ListAsync(token)
        );
        bool published = false;
        try
        {
            // Some drivers go on after a cancellation.
            HostTenantSnapshot read = Publish(
                number,
                at,
                await rows.WaitAsync(token)
            );
            published = true;
            return read;
        }
        catch (HostTenantListException error)
        {
            LogRefused(_logger, error.Message);
            throw;
        }
        catch (Exception error)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!_stopped.IsCancellationRequested)
            {
                LogFailed(
                    _logger,
                    token.IsCancellationRequested
                        ? nameof(TimeoutException)
                        : error.GetType().Name
                );
            }
            // Not as the inner exception: a provider names the server, the
            // database and the login in its messages.
            throw new TenantUnavailableException();
        }
        finally
        {
            // A caller that gave up and a host that stops say nothing of the
            // list.
            if (
                !published
                && !cancellationToken.IsCancellationRequested
                && !_stopped.IsCancellationRequested
            )
            {
                Fail(number);
            }
            if (!rows.IsCompleted)
            {
                Interlocked.Increment(ref _behind);
#pragma warning disable CA2025 // The read was cancelled: a token whose source is disposed after that stays cancelled.
                _ = LeaveBehindAsync(rows);
#pragma warning restore CA2025
            }
            else
            {
                // It can have failed just after the wait ended: observed here,
                // its message reaches no log of the host.
                _ = rows.Exception;
            }
        }
    }

    public void Dispose()
    {
        if (!_stopped.IsCancellationRequested)
        {
            _stopping.Cancel();
            _stopping.Dispose();
        }
    }

    /// <summary>Reads the list and says whether it could; the reason is in the log.</summary>
    internal async Task<bool> TryReadAsync()
    {
        try
        {
            await ReadAsync(CancellationToken.None);
            return true;
        }
        catch (Exception error)
            when (error is TenantAccessException or HostTenantListException)
        {
            return false;
        }
    }

    // Unknown is answered only by a read that started after the question: an
    // older one can miss a tenant that was added since.
    private ValueTask<TenantDatabaseEntry?> FindAsync<TKey>(
        TKey key,
        Func<HostTenantSnapshot, TKey, HostTenantMatch> find,
        CancellationToken cancellationToken
    )
    {
        long asked = Volatile.Read(ref _started);
        HostTenantMatch match = Usable() is { } snapshot
            ? find(snapshot, key)
            : default;
        return match.Entry is { } entry
                ? ValueTask.FromResult<TenantDatabaseEntry?>(entry)
            : match.LeftOut
                ? ValueTask.FromException<TenantDatabaseEntry?>(
                    new TenantUnavailableException()
                )
            : new(SearchAsync(key, find, asked, cancellationToken));
    }

    private async Task<TenantDatabaseEntry?> SearchAsync<TKey>(
        TKey key,
        Func<HostTenantSnapshot, TKey, HostTenantMatch> find,
        long asked,
        CancellationToken cancellationToken
    )
    {
        for (int round = 0; ; round++)
        {
            // The first round can join a read that started before the question.
            Task<bool>? read = round < 2 ? Extra() : null;
            bool renewed =
                read is not null && await read.WaitAsync(cancellationToken);
            if (Usable() is { } snapshot)
            {
                HostTenantMatch match = find(snapshot, key);
                if (match.LeftOut)
                {
                    throw new TenantUnavailableException();
                }
                if (match.Entry is not null || snapshot.Number > asked)
                {
                    return match.Entry;
                }
            }
            if (!renewed)
            {
                throw new TenantUnavailableException();
            }
        }
    }

    // The extra read that runs or waits, or a new one, which starts a second
    // after the last one: a tenant that was just added is found and not
    // refused. Null when the last one failed less than a second ago. Its task
    // never fails and says whether it read.
    private Task<bool>? Extra()
    {
        lock (_gate)
        {
            if (_extra is { IsCompleted: false })
            {
                return _extra;
            }
            if (_stopped.IsCancellationRequested)
            {
                return null;
            }
            TimeSpan wait = TimeSpan.Zero;
            if (
                _extraAt is { } last
                && _time.GetUtcNow() - last is var gap
                && gap >= TimeSpan.Zero
                && gap < ExtraGap
            )
            {
                if (_extraFailed)
                {
                    return null;
                }
                wait = ExtraGap - gap;
            }
            return _extra = Detached(() => ReadAfterAsync(wait));
        }
    }

    private async Task<bool> ReadAfterAsync(TimeSpan wait)
    {
        if (wait > TimeSpan.Zero)
        {
            await Task.Delay(wait, _time, _stopped)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        lock (_gate)
        {
            _extraAt = _time.GetUtcNow();
        }
        bool read = !_stopped.IsCancellationRequested && await TryReadAsync();
        lock (_gate)
        {
            _extraFailed = !read;
        }
        return read;
    }

    // A read that ends after a newer one does not replace it.
    private HostTenantSnapshot Publish(
        long number,
        DateTimeOffset at,
        IReadOnlyList<TenantDatabaseEntry>? listed
    )
    {
        // A copy: the host may keep and change its own.
        TenantDatabaseEntry?[] entries = listed is null
            ? throw new HostTenantListException("The list is null.")
            : [.. listed];
        HostTenantSnapshot read;
        string[] added = [];
        lock (_gate)
        {
            read = Choose(number, at, entries, out HashSet<string> reasons);
            if (_current is null || _current.Number < number)
            {
                _current = read;
                added = [.. reasons.Except(_reasons)];
                _reasons = reasons;
            }
        }
        foreach (string reason in added)
        {
            LogLeftOut(_logger, reason);
        }
        return read;
    }

    // A row that breaks a rule is left out and the others stay. A tenant that
    // this process knows keeps its place; of new rows that share an index or
    // an id none is taken, or the order of the rows would choose.
    private HostTenantSnapshot Choose(
        long number,
        DateTimeOffset at,
        TenantDatabaseEntry?[] entries,
        out HashSet<string> reasons
    )
    {
        var indexes = new Dictionary<short, int>();
        // As a database whose collation ignores case and trailing spaces
        // compares them.
        var tenants = new Dictionary<string, int>(
            StringComparer.OrdinalIgnoreCase
        );
        foreach (TenantDatabaseEntry? entry in entries)
        {
            if (entry is null)
            {
                continue;
            }
            Count(indexes, entry.Index);
            if (TenantIds.IsValid(entry.TenantId))
            {
                Count(tenants, entry.TenantId.TrimEnd());
            }
        }
        reasons = [];
        var kept = new Dictionary<short, TenantDatabaseEntry>();
        var leftOut = new List<TenantDatabaseEntry?>();
        foreach (TenantDatabaseEntry? entry in entries)
        {
            if (Fault(entry, indexes, tenants, kept) is { } fault)
            {
                reasons.Add(fault);
                leftOut.Add(entry);
            }
            else
            {
                kept.Add(entry!.Index, entry);
            }
        }
        var places = new HashSet<short>();
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (TenantDatabaseEntry? entry in leftOut)
        {
            places.Add(
                entry is { Index: > 0 } && !kept.ContainsKey(entry.Index)
                    ? entry.Index
                    : TenantDatabase.Unplaced
            );
            if (entry?.TenantId is not { } name)
            {
                continue;
            }
            names.Add(name);
            if (!_indexes.TryGetValue(name.TrimEnd(), out short before))
            {
                continue;
            }
            // Its tokens and partitions name the index that it had.
            if (!kept.TryGetValue(before, out TenantDatabaseEntry? same))
            {
                places.Add(before);
            }
            // Two rows of one tenant can disagree, also on the index: the
            // suspension holds.
            else if (
                entry.Suspended
                && string.Equals(same.TenantId, name, StringComparison.Ordinal)
            )
            {
                kept[before] = same with { Suspended = true };
            }
        }
        // The tenant that had such an index can be in the list under another
        // spelling, so it is not known to be gone.
        foreach (short place in places)
        {
            if (_owners.TryGetValue(place, out string? owner))
            {
                names.Add(owner);
            }
        }
        // Only what was taken: a row left out leaves no trace.
        foreach (TenantDatabaseEntry entry in kept.Values)
        {
            _owners[entry.Index] = entry.TenantId;
            _indexes[entry.TenantId.TrimEnd()] = entry.Index;
        }
        return new(number, at, kept.Values, places, names);

        static void Count<TKey>(Dictionary<TKey, int> counts, TKey key)
            where TKey : notnull =>
            counts[key] = counts.GetValueOrDefault(key) + 1;
    }

    // The rule that a row breaks, with the index and never the tenant id.
    private string? Fault(
        TenantDatabaseEntry? entry,
        Dictionary<short, int> indexes,
        Dictionary<string, int> tenants,
        Dictionary<short, TenantDatabaseEntry> kept
    )
    {
        if (entry is null)
        {
            return "An entry of the list is null.";
        }
        if (entry.Index <= 0)
        {
            return entry.Index == 0
                ? "A tenant has index 0, which is the account database."
                : $"Index {entry.Index} is negative.";
        }
        if (!TenantIds.IsValid(entry.TenantId))
        {
            return $"The tenant id of index {entry.Index} is not valid: it has 1 to 128 characters, is not blank and has no control characters.";
        }
        if (_owners.TryGetValue(entry.Index, out string? owner))
        {
            return !string.Equals(
                    owner,
                    entry.TenantId,
                    StringComparison.Ordinal
                )
                    ? $"Index {entry.Index} belonged to another tenant; an index is never given to a second one."
                : kept.ContainsKey(entry.Index)
                    ? $"Index {entry.Index} is listed twice."
                : null;
        }
        return _indexes.TryGetValue(entry.TenantId.TrimEnd(), out short before)
                ? $"The tenant of index {entry.Index} had index {before} before; the index of a tenant never changes."
            : indexes[entry.Index] > 1 ? $"Index {entry.Index} is listed twice."
            : tenants[entry.TenantId.TrimEnd()] > 1
                ? $"The tenant id of index {entry.Index} is listed twice, or differs from another one only in case or trailing spaces."
            : null;
    }

    private void Fail(long number)
    {
        lock (_gate)
        {
            _failed = Math.Max(_failed, number);
        }
    }

    private async Task LeaveBehindAsync(Task rows)
    {
        await rows.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        Interlocked.Decrement(ref _behind);
    }

    // Several callers share a read. It carries nothing of the one that started
    // it, such as its tenant, which can end before the read does.
    private static Task<T> Detached<T>(Func<Task<T>> work)
    {
        if (ExecutionContext.IsFlowSuppressed())
        {
            return Task.Run(work);
        }
        using (ExecutionContext.SuppressFlow())
        {
            return Task.Run(work);
        }
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The list of tenants could not be read ({ErrorType}). Known tenants keep working until the last list is older than MaximumStaleness."
    )]
    private static partial void LogFailed(ILogger logger, string errorType);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "A tenant is left out of the list of tenants: {Reason} It is unavailable, and work over every database is not complete, until the list is right."
    )]
    private static partial void LogLeftOut(ILogger logger, string reason);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The list of tenants is refused: {Reason} Known tenants keep working until the last list is older than MaximumStaleness."
    )]
    private static partial void LogRefused(ILogger logger, string reason);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The list of tenants is not read: {Count} earlier reads did not end after their limit. The next one starts when one of them ends."
    )]
    private static partial void LogBehind(ILogger logger, int count);
}
