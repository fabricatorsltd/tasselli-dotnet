using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The tenant database router of the tests. It lists the indexes it is given,
// the first as the account database, or answers as another router. A test
// replaces the answers it needs; a call it did not expect throws. Its frame
// follows the rules of a tenant: none for index 0, closed when the work ends,
// and no other tenant opened or entered from inside it.
internal sealed class FakeTenantRouter : ITenantDatabaseRouter
{
    private readonly Lock _gate = new();
    private readonly List<short> _indexes = [];
    private readonly AsyncLocal<Frame?> _frame = new();
    private readonly ITenantDatabaseRouter? _inner;
    private int _listings;
    private int _indexQueries;

    public TenantDatabase AccountDatabase { get; init; }

    public TenantListState ListState =>
        _inner?.ListState ?? TenantListState.Fixed;

    public IReadOnlyList<TenantDatabase> LeftOut => _inner?.LeftOut ?? [];

    public int Listings => Volatile.Read(ref _listings);

    public int IndexQueries => Volatile.Read(ref _indexQueries);

    // The index of the running tenant, for another router with frames of its own.
    public Func<short?>? Running { get; init; }

    // The index of the open frame; null outside one.
    public short? Current =>
        Running is { } running ? running()
        : _inner is FakeTenantRouter inner ? inner.Current
        : _frame.Value is { Closed: false } frame ? frame.Index
        : null;

    // The databases work was run for.
    public ConcurrentQueue<short> Runs { get; } = [];

    // The databases that accept no dispatch.
    public ConcurrentBag<short> Suspended { get; } = [];

    // The databases whose frame does not open.
    public ConcurrentBag<short> Unavailable { get; } = [];

    // The databases that do not open.
    public ConcurrentBag<short> Broken { get; } = [];

    // The attempts to open a broken database.
    public ConcurrentQueue<short> Failed { get; } = [];

    public ConcurrentQueue<TenantOpening> Openings { get; } = [];

    public IEnumerable<short> Opened => Openings.Select(item => item.Index);

    // The index of a scope.
    public Func<string, short?>? Scope { get; init; }

    // Whether an index is known; without it, whether it is listed.
    public Func<short, bool>? Knows { get; init; }

    // One listing, in place of the indexes.
    public Func<
        CancellationToken,
        ValueTask<IEnumerable<TenantDatabase?>>
    >? List { get; init; }

    public Func<DbContext, ValueTask<short?>>? IndexOf { get; init; }

    // Whether a role has a principal; without it, every role has one.
    public Func<TenantDatabaseAccess, bool>? Principal { get; init; }

    public Func<
        TenantDatabase,
        TenantDatabaseAccess,
        CancellationToken,
        ValueTask<DbContext>
    >? Open { get; init; }

    public FakeTenantRouter(params short[] indexes)
    {
        _indexes.AddRange(indexes);
        AccountDatabase = new(indexes.FirstOrDefault());
    }

    public FakeTenantRouter(ITenantDatabaseRouter inner)
    {
        _inner = inner;
        AccountDatabase = inner.AccountDatabase;
    }

    public void Add(short index)
    {
        lock (_gate)
        {
            _indexes.Add(index);
        }
    }

    public void Remove(short index)
    {
        lock (_gate)
        {
            _indexes.Remove(index);
        }
    }

    public ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    ) =>
        Scope is { } answer
            ? ValueTask.FromResult<TenantDatabase?>(
                answer(scope) is { } index ? new(index) : null
            )
            : Inner().ForScopeAsync(scope, cancellationToken);

    public ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        Knows is null && _inner is not null
            ? _inner.ForIndexAsync(index, cancellationToken)
            : ValueTask.FromResult<TenantDatabase?>(
                (Knows?.Invoke(index) ?? Indexes().Contains(index))
                    ? new(index)
                    : null
            );

    public async IAsyncEnumerable<TenantDatabase> AllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        Interlocked.Increment(ref _listings);
        if (List is null && _inner is not null)
        {
            await foreach (
                TenantDatabase database in _inner.AllAsync(cancellationToken)
            )
            {
                yield return database;
            }
            yield break;
        }
        foreach (
            TenantDatabase? database in await ListedAsync(cancellationToken)
        )
        {
            await Task.Yield();
            yield return database!;
        }
    }

    public ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        Interlocked.Increment(ref _indexQueries);
        return IndexOf is { } answer
            ? answer(context)
            : Inner().IndexOfAsync(context, cancellationToken);
    }

    public ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        if (Broken.Contains(database.Index))
        {
            Failed.Enqueue(database.Index);
            throw new InvalidOperationException("The database is down.");
        }
        short? frame = Current;
        if (frame is not null && database.Index != 0)
        {
            RequireSame(frame.Value, database);
        }
        Openings.Enqueue(new(database.Index, access, frame));
        return Open is { } open
            ? open(database, access, cancellationToken)
            : Inner().OpenAsync(database, access, cancellationToken);
    }

    public async ValueTask<TResult> RunAsync<TResult>(
        TenantDatabase database,
        Func<TenantDatabase, CancellationToken, ValueTask<TResult>> work,
        CancellationToken cancellationToken
    )
    {
        Runs.Enqueue(database.Index);
        if (Unavailable.Contains(database.Index))
        {
            throw new InvalidOperationException("The tenant is unavailable.");
        }
        if (_inner is not null)
        {
            return await _inner.RunAsync(database, work, cancellationToken);
        }
        if (Current is { } open)
        {
            RequireSame(open, database);
        }
        if (database.Index == 0)
        {
            return await work(database, cancellationToken);
        }
        var frame = new Frame(database.Index);
        _frame.Value = frame;
        try
        {
            return await work(database, cancellationToken);
        }
        finally
        {
            frame.Closed = true;
        }
    }

    public bool AcceptsDispatch(TenantDatabase database) =>
        !Suspended.Contains(database.Index)
        && _inner?.AcceptsDispatch(database) != false;

    public bool HasPrincipal(TenantDatabaseAccess access) =>
        Principal?.Invoke(access) ?? _inner?.HasPrincipal(access) ?? true;

    // Does not count as a listing.
    public async ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    ) =>
        List is null && _inner is not null
            ? await _inner.SnapshotAsync(cancellationToken)
            : new(
                [
                    .. (await ListedAsync(cancellationToken)).Select(item =>
                        item!
                    ),
                ],
                TimeSpan.Zero
            );

    public string? FaultOf(
        TenantDatabase database,
        TenantDatabaseAccess access
    ) => _inner?.FaultOf(database, access);

    private static void RequireSame(short open, TenantDatabase database)
    {
        if (database.Index != open)
        {
            throw new InvalidOperationException(
                $"Database {database.Index} was used in the frame of database {open}."
            );
        }
    }

    private async ValueTask<IEnumerable<TenantDatabase?>> ListedAsync(
        CancellationToken cancellationToken
    ) =>
        List is { } list
            ? await list(cancellationToken)
            : Indexes().Select(index => new TenantDatabase(index));

    private short[] Indexes()
    {
        lock (_gate)
        {
            return [.. _indexes];
        }
    }

    private ITenantDatabaseRouter Inner() =>
        _inner ?? throw new NotSupportedException();

    private sealed class Frame(short index)
    {
        private volatile bool _closed;

        public short Index { get; } = index;

        public bool Closed
        {
            get => _closed;
            set => _closed = value;
        }
    }
}

internal sealed record TenantOpening(
    short Index,
    TenantDatabaseAccess Access,
    short? Frame
);
