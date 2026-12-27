using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy.Rows;

namespace Tasselli.Integrations.Tests;

// A started host with the rows of two tenants in one SQLite file or in one
// database of the test server. What tenant A stores starts with "A", what
// tenant B stores with "B".
internal sealed class RowsFixture : IAsyncDisposable
{
    // Ids that a text column and a Guid column both accept.
    public const string A = "0f8fad5b-d9cb-469f-a165-70867728950a";
    public const string B = "0f8fad5b-d9cb-469f-a165-70867728950b";

    private readonly string? _file;
    private readonly DbContextOptions<RowsDb> _plain;
    private readonly IHost _host;

    /// <summary>The commands the host sent.</summary>
    public ConcurrentQueue<string> Commands { get; } = new();

    /// <summary>The queries the host compiled.</summary>
    public ConcurrentQueue<string> Compiled { get; } = new();

    public IServiceProvider Services => _host.Services;

    public ITenantScope Tenants => Services.GetRequiredService<ITenantScope>();

    public ITenantRows Rows => Services.GetRequiredService<ITenantRows>();

    private RowsFixture(
        bool server,
        bool pooled,
        Action<IServiceCollection>? others
    )
    {
        string connection;
        if (server)
        {
            connection = TestServer.ConnectionString(
                TestServer.NewDatabase("rows")
            );
        }
        else
        {
            _file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-rows-" + Guid.NewGuid().ToString("N") + ".db"
            );
            connection = "Data Source=" + _file + ";Pooling=False";
        }
        void Use(DbContextOptionsBuilder options)
        {
            if (server)
            {
                TestServer.UseConnection(options, connection);
            }
            else
            {
                options.UseSqlite(connection);
            }
        }
        var plain = new DbContextOptionsBuilder<RowsDb>();
        Use(plain);
        _plain = plain.Options;

        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        void Logged(DbContextOptionsBuilder options)
        {
            Use(options);
            options.LogTo(
                (id, _) =>
                    id == RelationalEventId.CommandExecuting
                    || id == CoreEventId.QueryCompilationStarting,
                data =>
                    (
                        data.EventId == RelationalEventId.CommandExecuting
                            ? Commands
                            : Compiled
                    ).Enqueue(data.ToString())
            );
        }
        if (pooled)
        {
            builder.Services.AddPooledDbContextFactory<RowsDb>(Logged);
        }
        else
        {
            builder.Services.AddDbContextFactory<RowsDb>(Logged);
        }
        others?.Invoke(builder.Services);
        builder.Services.AddTasselliTenantRows<RowsDb>();
        _host = builder.Build();
    }

    public static async Task<RowsFixture> CreateAsync(
        bool server = false,
        bool pooled = false,
        Action<IServiceCollection>? others = null
    )
    {
        var fixture = new RowsFixture(server, pooled, others);
        await using (RowsDb plain = fixture.Plain())
        {
            await plain.Database.EnsureCreatedAsync();
            plain.Add(new Country { Id = 1, Name = "Italy" });
            await plain.SaveChangesAsync();
        }
        await fixture._host.StartAsync();
        await fixture.SeedAsync(A, "A");
        await fixture.SeedAsync(B, "B");
        fixture.Commands.Clear();
        return fixture;
    }

    /// <summary>A context of the host.</summary>
    public RowsDb Context() =>
        Services
            .GetRequiredService<IDbContextFactory<RowsDb>>()
            .CreateDbContext();

    /// <summary>A context without the interceptors, to look at what is stored.</summary>
    public RowsDb Plain() => new(_plain);

    /// <summary>A context built by hand that only reads.</summary>
    public RowsDb ReadOnly()
    {
        var options = new DbContextOptionsBuilder<RowsDb>(_plain);
        options.UseTasselliReadOnlyTenantRows();
        return new(options.Options);
    }

    /// <summary>Runs work in a tenant, with a new context; without one for null.</summary>
    public async Task InAsync(string? tenantId, Func<RowsDb, Task> work)
    {
        async Task RunAsync(CancellationToken cancellationToken)
        {
            await using RowsDb context = Context();
            await work(context);
        }
        await (
            tenantId is null
                ? RunAsync(CancellationToken.None)
                : Tenants.RunAsync(tenantId, RunAsync, CancellationToken.None)
        );
    }

    /// <summary>Runs work across tenants, with a new context.</summary>
    public Task AcrossAsync(Func<RowsDb, Task> work) =>
        Rows.RunAcrossTenantsAsync(
            async _ =>
            {
                await using RowsDb context = Context();
                await work(context);
            },
            CancellationToken.None
        );

    /// <summary>Every row that is stored, whoever it belongs to.</summary>
    public async Task<T[]> StoredAsync<T>()
        where T : class
    {
        await using RowsDb plain = Plain();
        return await plain
            .Set<T>()
            .IgnoreQueryFilters()
            .AsNoTracking()
            .ToArrayAsync();
    }

    /// <summary>The invoice that the host stored for a tenant at the beginning.</summary>
    public async Task<Invoice> InvoiceOfAsync(string tenantId) =>
        (await StoredAsync<Invoice>()).Single(invoice =>
            invoice.TenantId == tenantId && !invoice.Archived
        );

    /// <summary>Everything that is stored, as text that two moments can compare.</summary>
    public async Task<string> SnapshotAsync()
    {
        await using RowsDb plain = Plain();
        var lines = new List<string>();
        lines.AddRange(
            (await StoredAsync<Invoice>()).Select(row =>
                $"invoice {row.Id} {row.TenantId} {row.Number} {row.Archived} {row.CountryId} {row.Address?.City} {row.Terms?.Days}"
            )
        );
        lines.AddRange(
            (await StoredAsync<InvoiceLine>()).Select(row =>
                $"line {row.Id} {row.TenantId} {row.InvoiceId} {row.Text}"
            )
        );
        lines.AddRange(
            (await StoredAsync<Tag>()).Select(row =>
                $"tag {row.Id} {row.TenantId} {row.Name}"
            )
        );
        lines.AddRange(
            (await StoredAsync<Document>()).Select(row =>
                $"document {row.Id} {row.TenantId} {row.Title}"
            )
        );
        lines.AddRange(
            (await StoredAsync<Site>()).Select(row =>
                $"site {row.Id} {row.TenantId} {row.Name}"
            )
        );
        lines.AddRange(
            (await StoredAsync<Room>()).Select(row =>
                $"room {row.SiteId} {row.Number} {row.TenantId} {row.Name}"
            )
        );
        lines.AddRange(
            (await StoredAsync<TenantSettings>()).Select(row =>
                $"settings {row.TenantId} {row.Theme}"
            )
        );
        lines.AddRange(
            (await StoredAsync<Country>()).Select(row =>
                $"country {row.Id} {row.Name}"
            )
        );
        lines.Sort(StringComparer.Ordinal);
        return string.Join('\n', lines);
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        await using (RowsDb plain = Plain())
        {
            await plain.Database.EnsureDeletedAsync();
        }
        _host.Dispose();
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }

    // No row names its tenant: the save does.
    private Task SeedAsync(string tenantId, string letter) =>
        InAsync(tenantId, async context =>
        {
            context.Add(
                new Invoice
                {
                    Number = letter + "-1",
                    CountryId = 1,
                    Address = new Address { City = letter + " city" },
                    Terms = new Terms { Days = 30 },
                    Lines = { new InvoiceLine { Text = letter + " line" } },
                    Tags = { new Tag { Name = letter + " tag" } },
                }
            );
            context.Add(
                new Invoice { Number = letter + "-0", Archived = true }
            );
            context.Add(new Contract { Title = letter + " contract" });
            context.Add(new Letter { Title = letter + " letter" });
            context.Add(
                new Site
                {
                    Id = 1,
                    Name = letter + " site",
                    Rooms =
                    {
                        new Room { Number = 1, Name = letter + " room" },
                    },
                }
            );
            context.Add(new TenantSettings { Theme = letter + " theme" });
            await context.SaveChangesAsync();
        });
}
