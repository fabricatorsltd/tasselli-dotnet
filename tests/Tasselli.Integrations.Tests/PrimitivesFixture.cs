using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Mailing;

namespace Tasselli.Integrations.Tests;

internal sealed class PrimitivesContext(
    DbContextOptions<PrimitivesContext> options,
    bool version028 = false
) : DbContext(options)
{
    public bool Version028 { get; } = version028;

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyConfiguration(new OneTimeIntentConfiguration());
        modelBuilder.ApplyConfiguration(new ActionLimitConfiguration());
        modelBuilder.ApplyConfiguration(new MailTemplateConfiguration());
        if (Version028)
        {
            // The 0.28 model had no subject index on one_time_intents.
            IMutableEntityType intents = modelBuilder
                .Entity<OneTimeIntentRecord>()
                .Metadata;
            intents.RemoveIndex(
                intents.FindIndex([
                    intents.FindProperty(
                        nameof(OneTimeIntentRecord.Authority)
                    )!,
                    intents.FindProperty(nameof(OneTimeIntentRecord.UserId))!,
                ])!
            );
        }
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
            "tasselli-primitives-" + Guid.NewGuid().ToString("N") + ".db"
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
                "TASSELLI_TEST_POSTGRES"
            )
                ?? throw new InvalidOperationException(
                    "A disposable PostgreSQL test server is required."
                );
            var builder = new Npgsql.NpgsqlConnectionStringBuilder(connection)
            {
                Database =
                    "tasselli_primitives_" + Guid.NewGuid().ToString("N"),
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

    // A separate model cache entry, so the two models never share one.
    public PrimitivesContext CreateDbContext(bool version028) =>
        new(
            new DbContextOptionsBuilder<PrimitivesContext>(_options)
                .ReplaceService<IModelCacheKeyFactory, VersionCacheKeyFactory>()
                .Options,
            version028
        );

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

internal sealed class VersionCacheKeyFactory : IModelCacheKeyFactory
{
    public object Create(DbContext context, bool designTime) =>
        (
            context.GetType(),
            context is PrimitivesContext { Version028: true },
            designTime
        );
}
