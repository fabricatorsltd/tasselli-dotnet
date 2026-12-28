using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// The router over the rows of a host with a list of its own. The test opens
// the databases, which the list then only allows or refuses.
internal sealed class ListedTenants : ITenantDatabaseSource, IDisposable
{
    private readonly TenantDatabaseEntry[] _rows;
    private readonly HostTenantList _list;
    private readonly ServiceProvider _services =
        new ServiceCollection().BuildServiceProvider();

    public FakeTenantRouter Router { get; }

    public ListedTenants(
        TimeProvider clock,
        Func<short, DbContext> open,
        params TenantDatabaseEntry[] rows
    )
    {
        _rows = rows;
        HostTenantSource source = new(() => this);
        _list = new(
            source,
            TimeSpan.FromSeconds(30),
            TimeSpan.FromMinutes(5),
            clock,
            NullLogger<HostTenantList>.Instance
        );
        Router = new(
            new HostTenantRouter<DbContext>(_list, source, new(), _services)
        )
        {
            Open = (database, _, _) => new(open(database.Index)),
        };
    }

    public ValueTask<IReadOnlyList<TenantDatabaseEntry>> ListAsync(
        CancellationToken cancellationToken
    ) => new(_rows);

    public ValueTask<DbContext> OpenAsync(
        TenantDatabaseEntry tenant,
        TenantDatabaseAccess access,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException();

    public void Dispose()
    {
        _list.Dispose();
        _services.Dispose();
    }
}
