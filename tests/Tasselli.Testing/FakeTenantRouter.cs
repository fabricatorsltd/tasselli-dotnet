using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The tenant database router of the tests. It lists the indexes it is given,
// the first as the account database, or answers as another router. A test
// replaces the answers it needs; a call it did not expect throws.
internal sealed class FakeTenantRouter : ITenantDatabaseRouter
{
    private readonly Lock _gate = new();
    private readonly List<short> _indexes = [];
    private readonly ITenantDatabaseRouter? _inner;
    private int _listings;
    private int _indexQueries;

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

    public TenantDatabase AccountDatabase { get; init; }

    public int Listings => Volatile.Read(ref _listings);

    public int IndexQueries => Volatile.Read(ref _indexQueries);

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

    public Func<
        TenantDatabase,
        TenantDatabaseAccess,
        CancellationToken,
        ValueTask<DbContext>
    >? Open { get; init; }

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
            TenantDatabase? database in List is { } list
                ? await list(cancellationToken)
                : Indexes().Select(index => new TenantDatabase(index))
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
        Openings.Enqueue(new(database.Index, access));
        return Open is { } open
            ? open(database, access, cancellationToken)
            : Inner().OpenAsync(database, access, cancellationToken);
    }

    private short[] Indexes()
    {
        lock (_gate)
        {
            return [.. _indexes];
        }
    }

    private ITenantDatabaseRouter Inner() =>
        _inner ?? throw new NotSupportedException();
}

internal sealed record TenantOpening(short Index, TenantDatabaseAccess Access);
