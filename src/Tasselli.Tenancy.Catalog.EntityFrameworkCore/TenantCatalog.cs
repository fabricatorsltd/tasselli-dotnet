using Microsoft.Extensions.Logging;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy.Catalog;

internal sealed record TenantCatalogSettings(
    int RequiredSchemaVersion,
    TimeSpan RefreshInterval,
    TimeSpan MaximumStaleness,
    TimeSpan IdentityInterval
);

// The snapshot of the catalog that this process works with, and its reads
// (RFC 0017, Catalog).
internal sealed partial class TenantCatalog : IDisposable
{
    /// <summary>The shortest gap between two extra reads of the process.</summary>
    internal static readonly TimeSpan ExtraGap = TimeSpan.FromSeconds(1);

    // The reads that may go on after their limit, on a database that hangs.
    private const int MaximumBehind = 4;

    private readonly Lock _gate = new();
    private readonly CancellationTokenSource _stopping = new();
    private readonly ITenantCatalogSource _source;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private volatile TenantCatalogSnapshot? _current;
    private Task<bool>? _extra;
    private DateTimeOffset? _extraAt;
    private bool _extraFailed;
    private long _started;
    private long _failed;
    private int _behind;

    public TenantCatalogSettings Settings { get; }

    /// <summary>Ends the reads and the checks that run when the host is disposed.</summary>
    public CancellationToken Stopping { get; }

    /// <summary>The last snapshot, however old it is; null before the first read.</summary>
    public TenantCatalogSnapshot? Last => _current;

    /// <summary>Whether a read that started after the last snapshot failed.</summary>
    public bool LastReadFailed =>
        Volatile.Read(ref _failed) > (_current?.Number ?? 0);

    /// <summary>How long one read may take.</summary>
    internal TimeSpan ReadLimit { get; set; } = TimeSpan.FromSeconds(10);

    public TenantCatalog(
        ITenantCatalogSource source,
        TenantCatalogSettings settings,
        TimeProvider time,
        ILogger<TenantCatalog> logger
    )
    {
        _source = source;
        Settings = settings;
        _time = time;
        _logger = logger;
        Stopping = _stopping.Token;
    }

    /// <summary>Whether this process reads the connections of a role.</summary>
    public bool Reads(TenantDatabaseAccess access) => _source.Reads(access);

    /// <summary>The last snapshot while it is young enough to work with.</summary>
    public TenantCatalogSnapshot? Usable() =>
        _current is { } snapshot
        && IsWithin(snapshot.ReadAt, Settings.MaximumStaleness)
            ? snapshot
            : null;

    /// <summary>The tenant with this id; null when it is unknown, retired or not ready yet.</summary>
    public ValueTask<TenantCatalogEntry?> FindAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        FindAsync(
            tenantId,
            static (snapshot, key) => snapshot.Of(key),
            cancellationToken
        );

    /// <summary>The tenant with this index; null as for an id.</summary>
    public ValueTask<TenantCatalogEntry?> FindAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        FindAsync(
            index,
            static (snapshot, key) => snapshot.Of(key),
            cancellationToken
        );

    /// <summary>A snapshot to work with, from an extra read when the last one is too old.</summary>
    public async ValueTask<TenantCatalogSnapshot> SnapshotAsync(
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
    /// Reads the catalog now. The answer is what this read listed, also when a
    /// newer one replaced it as the snapshot meanwhile.
    /// </summary>
    public async Task<TenantCatalogRead> ReadAsync(
        CancellationToken cancellationToken
    )
    {
        if (Volatile.Read(ref _behind) >= MaximumBehind)
        {
            LogBehind(_logger, MaximumBehind);
            Fail(Interlocked.Increment(ref _started));
            throw new TenantUnavailableException();
        }
        long number = Interlocked.Increment(ref _started);
        DateTimeOffset at = _time.GetUtcNow();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(
            cancellationToken,
            Stopping
        );
        limit.CancelAfter(ReadLimit);
        CancellationToken token = limit.Token;
        Task<IReadOnlyList<TenantCatalogRow>> rows = SharedWork.Run(() =>
            _source.ReadAsync(token)
        );
        bool published = false;
        try
        {
            // Some drivers go on after a cancellation.
            var read = new TenantCatalogRead(
                number,
                at,
                await rows.WaitAsync(token)
            );
            Publish(read);
            published = true;
            return read;
        }
        catch (Exception error) when (error is not TenantMappingException)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Stopping.IsCancellationRequested)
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
            // catalog.
            if (
                !published
                && !cancellationToken.IsCancellationRequested
                && !Stopping.IsCancellationRequested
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

    /// <summary>Asks for an extra read and does not wait for it.</summary>
    public void ReadSoon() => _ = Extra();

    /// <summary>Whether an instant is in the past and not longer ago than this.</summary>
    public bool IsWithin(DateTimeOffset at, TimeSpan longest)
    {
        // A clock that was set back does not make anything younger.
        TimeSpan age = _time.GetUtcNow() - at;
        return age >= TimeSpan.Zero && age <= longest;
    }

    /// <summary>The time since an instant.</summary>
    public TimeSpan Age(DateTimeOffset at) => _time.GetUtcNow() - at;

    public DateTimeOffset Now() => _time.GetUtcNow();

    public void Dispose()
    {
        if (!Stopping.IsCancellationRequested)
        {
            _stopping.Cancel();
            _stopping.Dispose();
        }
    }

    /// <summary>Reads the catalog and says whether it could; the reason is in the log.</summary>
    internal async Task<bool> TryReadAsync()
    {
        try
        {
            await ReadAsync(CancellationToken.None);
            return true;
        }
        catch (TenantAccessException)
        {
            return false;
        }
        catch (TenantMappingException error)
        {
            LogFailed(_logger, error.GetType().Name);
            return false;
        }
    }

    // Unknown is answered only by a read that started after the question: an
    // older one can miss a tenant that was activated since.
    private ValueTask<TenantCatalogEntry?> FindAsync<TKey>(
        TKey key,
        Func<TenantCatalogSnapshot, TKey, TenantCatalogEntry?> find,
        CancellationToken cancellationToken
    )
    {
        long asked = Volatile.Read(ref _started);
        return Usable() is { } snapshot && find(snapshot, key) is { } entry
            ? ValueTask.FromResult<TenantCatalogEntry?>(entry)
            : new(SearchAsync(key, find, asked, cancellationToken));
    }

    private async Task<TenantCatalogEntry?> SearchAsync<TKey>(
        TKey key,
        Func<TenantCatalogSnapshot, TKey, TenantCatalogEntry?> find,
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
                TenantCatalogEntry? entry = find(snapshot, key);
                if (entry is not null || snapshot.Number > asked)
                {
                    return entry;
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
            if (Stopping.IsCancellationRequested)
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
            return _extra = SharedWork.Run(() => ReadAfterAsync(wait));
        }
    }

    private async Task<bool> ReadAfterAsync(TimeSpan wait)
    {
        if (wait > TimeSpan.Zero)
        {
            await Task.Delay(wait, _time, Stopping)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        lock (_gate)
        {
            _extraAt = _time.GetUtcNow();
        }
        bool read = !Stopping.IsCancellationRequested && await TryReadAsync();
        lock (_gate)
        {
            _extraFailed = !read;
        }
        return read;
    }

    // A read that ends after a newer one changes nothing.
    private void Publish(TenantCatalogRead read)
    {
        lock (_gate)
        {
            if (_current is null || _current.Number < read.Number)
            {
                _current = new(read, _current);
            }
        }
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

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The tenant catalog could not be read ({ErrorType}). Known tenants keep working until the last list is older than MaximumStaleness."
    )]
    private static partial void LogFailed(ILogger logger, string errorType);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "The tenant catalog is not read: {Count} earlier reads did not end after their limit. The next one starts when one of them ends."
    )]
    private static partial void LogBehind(ILogger logger, int count);
}

// Work that several callers share. It carries nothing of the one that started
// it, such as its tenant, which can end before the work does.
internal static class SharedWork
{
    public static Task<T> Run<T>(Func<Task<T>> work)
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
}
