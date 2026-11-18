using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Infrastructure.Mailing;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace Fabricators.Integrations.Tests;

internal sealed class PrimitivesContext(
    DbContextOptions<PrimitivesContext> options
) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(new MailTemplateConfiguration());
    }
}

internal sealed class PrimitivesFixture
    : IDbContextFactory<PrimitivesContext>,
        IAsyncDisposable
{
    private readonly DbContextOptions<PrimitivesContext> _options;

    public bool Postgres { get; }

    public string Path { get; } =
        System.IO.Path.Combine(
            System.IO.Path.GetTempPath(),
            "foundation-primitives-" + Guid.NewGuid().ToString("N") + ".db"
        );

    public PrimitivesFixture(
        bool postgres = false,
        params IInterceptor[] interceptors
    )
    {
        Postgres = postgres;
        var options = new DbContextOptionsBuilder<PrimitivesContext>();
        if (postgres)
        {
            string connection = Environment.GetEnvironmentVariable(
                "FOUNDATION_TEST_POSTGRES"
            )
                ?? throw new InvalidOperationException(
                    "A disposable PostgreSQL test server is required."
                );
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(connection)
            {
                Database =
                    "foundation_primitives_" + Guid.NewGuid().ToString("N"),
                IncludeErrorDetail = false,
            };
            options.UseNpgsql(builder.ConnectionString);
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + Path + ";Pooling=False;Default Timeout=30"
            );
        }
        _options = options.AddInterceptors(interceptors).Options;
    }

    public PrimitivesContext CreateDbContext() => new(_options);

    public async Task InitializeAsync()
    {
        await using PrimitivesContext context = CreateDbContext();
        await context.Database.EnsureCreatedAsync();
    }

    public async ValueTask DisposeAsync()
    {
        if (Postgres)
        {
            await using PrimitivesContext context = CreateDbContext();
            await context.Database.EnsureDeletedAsync();
        }
        else if (File.Exists(Path))
        {
            File.Delete(Path);
        }
    }
}
