using System.Collections.Concurrent;
using System.Data.Common;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;

namespace Tasselli.Tenancy;

// The router of a host that keeps its own list of tenants and opens its own
// contexts (RFC 0017, The router). Index 0 is the account database.
internal sealed class HostTenantRouter<TAccount> : ITenantDatabaseRouter
    where TAccount : DbContext
{
    private static readonly TenantDatabase Account = new(0);

    private readonly Lock _claiming = new();
    private readonly ConditionalWeakTable<DbContext, Tag> _opened = [];

    // Why the last opening of a database as a role failed.
    private readonly ConcurrentDictionary<
        (short Index, TenantDatabaseAccess Access),
        string
    > _faults = new();
    private readonly HostTenantList _list;
    private readonly HostTenantSource _source;
    private readonly HashSet<TenantDatabaseAccess> _roles;

    // Resolved at the first use: an interceptor of the account context can
    // need the router.
    private readonly Lazy<IDbContextFactory<TAccount>> _application;
    private readonly Lazy<IDbContextFactory<TAccount>?> _sealer;
    private readonly Lazy<IDbContextFactory<TAccount>?> _retention;

    public TenantDatabase AccountDatabase => Account;

    public IReadOnlyList<TenantDatabase> LeftOut => _list.Last?.LeftOut ?? [];

    public TenantListState ListState =>
        _list.Usable() is null ? TenantListState.TooOld
        : _list.LastReadFailed ? TenantListState.Unread
        : TenantListState.Current;

    public HostTenantRouter(
        HostTenantList list,
        HostTenantSource source,
        TenantDatabaseSourceOptions<TAccount> options,
        IServiceProvider services
    )
    {
        _list = list;
        _source = source;
        _roles = [.. options.Roles];
        _application = new(() =>
            services.GetRequiredService<IDbContextFactory<TAccount>>()
        );
        _sealer = new(() =>
            options.AccountSealerContextFactory?.Invoke(services)
        );
        _retention = new(() =>
            options.AccountRetentionContextFactory?.Invoke(services)
        );
    }

    public async ValueTask<TenantDatabase?> ForScopeAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(scope);
        return _source.Value.TenantOfScope(scope) is { } tenantId
            ? await ForTenantAsync(tenantId, cancellationToken)
            : null;
    }

    // Not through a scope, which the host can map to no tenant at all.
    public async ValueTask<TenantDatabase?> ForTenantAsync(
        string tenantId,
        CancellationToken cancellationToken
    ) =>
        TenantIds.IsValid(tenantId)
        && await _list.FindAsync(tenantId, cancellationToken) is { } entry
            ? new(entry.Index)
            : null;

    public async ValueTask<TenantDatabase?> ForIndexAsync(
        short index,
        CancellationToken cancellationToken
    ) =>
        index switch
        {
            0 => Account,
            < 0 => null,
            _ => await _list.FindAsync(index, cancellationToken) is { } entry
                ? new(entry.Index)
                : null,
        };

    // Always from a new read: an erasure must not miss a database that was
    // added on another node. The rows left out come last, and fail when they
    // are opened: without them the work would look complete.
    public async IAsyncEnumerable<TenantDatabase> AllAsync(
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        HostTenantSnapshot read = await _list.ReadAsync(cancellationToken);
        foreach (TenantDatabase database in read.Databases.Concat(read.LeftOut))
        {
            yield return database;
        }
    }

    // Answered at once while the list knows the tenant: a synchronous save
    // drops an answer that is still pending.
    public ValueTask<short?> IndexOfAsync(
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        string? named = _source.Value.TenantOf(context);
        // A pooled context comes back under a new lease, for any tenant: the
        // tag of an earlier one says nothing.
        if (
            _opened.TryGetValue(context, out Tag? tag)
            && tag.Lease == context.ContextId
        )
        {
            return ValueTask.FromResult<short?>(
                named is null || IsSame(named, tag.TenantId) ? tag.Index : null
            );
        }
        if (context is TAccount)
        {
            return ValueTask.FromResult<short?>(named is null ? 0 : null);
        }
        if (!TenantIds.IsValid(named))
        {
            return ValueTask.FromResult<short?>(null);
        }
        ValueTask<TenantDatabaseEntry?> found = _list.FindAsync(
            named!,
            cancellationToken
        );
        return found.IsCompletedSuccessfully
            ? ValueTask.FromResult(found.Result?.Index)
            : new(IndexAsync(found));
    }

    public async ValueTask<DbContext> OpenAsync(
        TenantDatabase database,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        if (!Enum.IsDefined(access))
        {
            throw new ArgumentOutOfRangeException(nameof(access));
        }
        IDbContextFactory<TAccount> account = Principal(access)
            ?? throw new InvalidOperationException(
                $"No {access} principal is registered; add the role to Roles of AddTasselliTenantDatabaseSource and set its account context factory."
            );
        if (database.Index == 0)
        {
            return await account.CreateDbContextAsync(cancellationToken);
        }
        TenantDatabaseEntry entry = await RequireAsync(
            database,
            cancellationToken
        );
        if (
            TenantFrame.Current is { } frame
            && !IsSame(frame.TenantId, entry.TenantId)
        )
        {
            throw new InvalidOperationException(
                "The database of another tenant cannot be opened from inside a tenant or from the work across tenants."
            );
        }
        (short, TenantDatabaseAccess) key = (entry.Index, access);
        try
        {
            DbContext context = await _source.Value.OpenAsync(
                entry,
                access,
                cancellationToken
            );
            await AcceptAsync(context, entry);
            _faults.TryRemove(key, out _);
            return context;
        }
        catch (Exception error)
        {
            // The exception of the host goes on as it is.
            if (!cancellationToken.IsCancellationRequested)
            {
                _faults[key] = Fault(error);
            }
            throw;
        }
    }

    public async ValueTask<TResult> RunAsync<TResult>(
        TenantDatabase database,
        Func<TenantDatabase, CancellationToken, ValueTask<TResult>> work,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        ArgumentNullException.ThrowIfNull(work);
        if (database.Index == 0)
        {
            return TenantFrame.Current is { TenantId: not null }
                ? throw new InvalidOperationException(
                    "The work of the account database cannot run inside a tenant."
                )
                : await work(database, cancellationToken);
        }
        // A suspended tenant too: erasure, sealing and retention go on. No
        // context is opened to try: an opening can hold a lock of the host.
        TenantDatabaseEntry entry = await RequireAsync(
            database,
            cancellationToken
        );
        TResult? result = default;
        await TenantFrame.RunAsync(
            entry.TenantId,
            async token => result = await work(database, token),
            cancellationToken
        );
        return result!;
    }

    // From the last list, however old: what the work needs is checked when it
    // runs, and an outage or a row left out does not look like a suspension.
    public bool AcceptsDispatch(TenantDatabase database)
    {
        ArgumentNullException.ThrowIfNull(database);
        return database.Index == 0
            || _list.Last?.Of(database.Index)
                is { LeftOut: true }
                    or { Entry.Suspended: false };
    }

    public bool HasPrincipal(TenantDatabaseAccess access) =>
        Principal(access) is not null;

    public async ValueTask<TenantDatabaseSnapshot> SnapshotAsync(
        CancellationToken cancellationToken
    )
    {
        HostTenantSnapshot snapshot = await _list.SnapshotAsync(
            cancellationToken
        );
        return new(snapshot.Databases, _list.Age(snapshot));
    }

    public string? FaultOf(TenantDatabase database, TenantDatabaseAccess access)
    {
        ArgumentNullException.ThrowIfNull(database);
        HostTenantMatch match = _list.Last?.Of(database.Index) ?? default;
        return match.LeftOut ? "left-out"
            : database.Index != 0 && match.Entry is null ? ""
            : _faults.GetValueOrDefault(
                (database.Index, access),
                "unreachable"
            );
    }

    private static bool IsSame(string? left, string? right) =>
        string.Equals(left, right, StringComparison.Ordinal);

    // A word for the health check: the message of an exception can carry
    // connection details.
    private static string Fault(Exception error)
    {
        for (Exception? cause = error; cause is not null; )
        {
            if (cause is TimeoutException)
            {
                return "timeout";
            }
            if (cause is DbException or SocketException or IOException)
            {
                return "unreachable";
            }
            cause = cause.InnerException;
        }
        return "refused";
    }

    private static async Task<short?> IndexAsync(
        ValueTask<TenantDatabaseEntry?> found
    ) => (await found)?.Index;

    // The factory of the account database for a role that the host declared;
    // never the one of another role.
    private IDbContextFactory<TAccount>? Principal(
        TenantDatabaseAccess access
    ) =>
        !_roles.Contains(access)
            ? null
            : access switch
            {
                TenantDatabaseAccess.Application => _application.Value,
                TenantDatabaseAccess.Sealer => _sealer.Value,
                TenantDatabaseAccess.Retention => _retention.Value,
                _ => null,
            };

    private async ValueTask<TenantDatabaseEntry> RequireAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    ) =>
        await _list.FindAsync(database.Index, cancellationToken)
        ?? throw new TenantUnknownException();

    // Tags the context, or refuses one that the rules do not allow.
    private async ValueTask AcceptAsync(
        DbContext? context,
        TenantDatabaseEntry entry
    )
    {
        if (context is null)
        {
            throw new InvalidOperationException(
                "ITenantDatabaseSource.OpenAsync answered null."
            );
        }
        // Not disposed: whoever got it first still uses it.
        if (!Claim(context, entry))
        {
            throw new InvalidOperationException(
                "ITenantDatabaseSource.OpenAsync answered a context that it had already given; it creates a new one at each call."
            );
        }
        try
        {
            string? fault =
                context is TAccount
                    ? "ITenantDatabaseSource.OpenAsync answered a context of the account type for a tenant; the two need different types."
                : _source.Value.TenantOf(context) is { } named
                && !IsSame(named, entry.TenantId)
                    ? "ITenantDatabaseSource.OpenAsync answered the context of another tenant."
                : null;
            if (fault is not null)
            {
                throw new InvalidOperationException(fault);
            }
        }
        catch
        {
            _opened.Remove(context);
            await context.DisposeAsync();
            throw;
        }
    }

    // Looks and tags in one step: two openings can get one context at the same
    // time. False when it carries the tag of its present lease.
    private bool Claim(DbContext context, TenantDatabaseEntry entry)
    {
        lock (_claiming)
        {
            if (
                _opened.TryGetValue(context, out Tag? tag)
                && tag.Lease == context.ContextId
            )
            {
                return false;
            }
            _opened.AddOrUpdate(
                context,
                new(entry.Index, entry.TenantId, context.ContextId)
            );
            return true;
        }
    }

    private sealed class Tag(short index, string tenantId, DbContextId lease)
    {
        public short Index { get; } = index;

        public string TenantId { get; } = tenantId;

        public DbContextId Lease { get; } = lease;
    }
}
