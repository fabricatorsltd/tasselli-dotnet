using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Infrastructure.Persistence;

namespace Tasselli.Integrations.Tests;

public sealed class ModulePersistenceTests
{
    [Fact]
    public async Task ModuleFactoryOwnsNewContextsAndHonorsTransactionsOnSqlite()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        await VerifyFactoryAsync(options => options.UseSqlite(connection));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task ModuleFactoryOwnsNewContextsAndHonorsTransactionsOnPostgres()
    {
        string connection = TestServer.ConnectionString(
            TestServer.NewDatabase("modules"),
            pooling: false
        );
        try
        {
            await VerifyFactoryAsync(options =>
                TestServer.UseConnection(options, connection)
            );
        }
        finally
        {
            await using var cleanup = new DbContext(
                TestServer.Options<DbContext>(connection)
            );
            await cleanup.Database.EnsureDeletedAsync();
        }
    }

    [Fact]
    public void ModelCacheSeparatesOrderedCompositionRevisionVariantAndDesignTime()
    {
        DbContextOptions<SharedContext> options =
            new DbContextOptionsBuilder<SharedContext>()
                .UseSqlite("Data Source=:memory:")
                .UseTasselliModuleModelCache()
                .Options;
        ModuleModelSet notes = Models(new("notes", "1", new NoteModel()));
        using var first = new SharedContext(options, notes);
        using var equivalent = new SharedContext(
            options,
            Models(new("notes", "1", new NoteModel()))
        );
        using var expanded = new SharedContext(
            options,
            Models(
                new("notes", "1", new NoteModel()),
                new("tags", "1", new TagModel())
            )
        );
        using var revised = new SharedContext(
            options,
            Models(new("notes", "2", new NoteModel()))
        );
        using var variant = new SharedContext(
            options,
            new ModuleModelSet(notes.Contributions, "schema-v2")
        );
        Assert.Same(first.Model, equivalent.Model);
        Assert.Null(first.Model.FindEntityType(typeof(Tag)));
        Assert.NotNull(expanded.Model.FindEntityType(typeof(Tag)));
        Assert.NotSame(first.Model, expanded.Model);
        Assert.NotSame(first.Model, revised.Model);
        Assert.NotSame(first.Model, variant.Model);
        var keys = new ModuleModelCacheKeyFactory();
        Assert.NotEqual(keys.Create(first, false), keys.Create(first, true));
        Assert.NotEqual(
            expanded.ModuleModels.Fingerprint,
            Models(
                new("tags", "1", new TagModel()),
                new("notes", "1", new NoteModel())
            ).Fingerprint
        );
        using var ordinary = new DbContext(
            new DbContextOptionsBuilder()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        Assert.Equal((typeof(DbContext), false), keys.Create(ordinary, false));
    }

    [Fact]
    public void ContributionSnapshotsAndRegistrationRejectAmbiguity()
    {
        ModuleModelContribution[] input = [new("notes", "1", new NoteModel())];
        var snapshot = new ModuleModelSet(input);
        string key = snapshot.Fingerprint;
        input[0] = new("tags", "1", new TagModel());
        Assert.Equal("notes", snapshot.Contributions[0].Id);
        Assert.Equal(key, snapshot.Fingerprint);
        Assert.Throws<ArgumentException>(() =>
            Models(
                new("duplicate", "1", new NoteModel()),
                new("duplicate", "2", new TagModel())
            )
        );
        Assert.Throws<ArgumentException>(() =>
            Models(new("", "1", new NoteModel()))
        );
        var services = new ServiceCollection();
        services.AddTasselliModuleDbContext<SharedContext>();
        services.AddTasselliModuleDbContext<SharedContext>();
        Assert.Single(services, value =>
            value.ServiceType == typeof(IModuleDbContextFactory)
        );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliModuleDbContext<DbContext>()
        );
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();
        Assert.Throws<InvalidOperationException>(() =>
            scope.ServiceProvider.GetRequiredService<IModuleDbContextFactory>()
        );
    }

    [Fact]
    public async Task EachKeyOpensItsOwnContext()
    {
        var services = new ServiceCollection();
        services.AddDbContextFactory<ControlContext>(options =>
            options.UseSqlite("Data Source=control.db")
        );
        services.AddDbContextFactory<DocumentsContext>(options =>
            options.UseSqlite("Data Source=documents.db")
        );
        // The factory without a key comes between the others: neither order
        // may matter.
        services.AddTasselliModuleDbContext<DocumentsContext>("documents");
        services.AddTasselliModuleDbContext<ControlContext>();
        services.AddTasselliModuleDbContext<ControlContext>("control");
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        await using DbContext plain = await scope
            .ServiceProvider.GetRequiredService<IModuleDbContextFactory>()
            .CreateDbContextAsync();
        await using DbContext control = await Keyed("control");
        await using DbContext documents = await Keyed("documents");

        Assert.IsType<ControlContext>(plain);
        Assert.IsType<ControlContext>(control);
        Assert.IsType<DocumentsContext>(documents);
        Assert.Equal(
            "Data Source=documents.db",
            documents.Database.GetConnectionString()
        );

        Task<DbContext> Keyed(string key) =>
            scope
                .ServiceProvider.GetRequiredKeyedService<IModuleDbContextFactory>(
                    key
                )
                .CreateDbContextAsync();
    }

    [Fact]
    public void AKeyNamesOneContext()
    {
        var services = new ServiceCollection();
        services.AddTasselliModuleDbContext<ControlContext>("control");
        services.AddTasselliModuleDbContext<ControlContext>("control");

        Assert.Single(services);
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliModuleDbContext<DocumentsContext>("control")
        );
        Assert.Throws<ArgumentException>(() =>
            services.AddTasselliModuleDbContext<DocumentsContext>(" ")
        );
        Assert.Single(services);
    }

    private static async Task VerifyFactoryAsync(
        Action<DbContextOptionsBuilder> configure
    )
    {
        var services = new ServiceCollection();
        services.AddSingleton(Models(new("notes", "1", new NoteModel())));
        services.AddDbContextFactory<SharedContext>(options =>
        {
            configure(options);
            options.UseTasselliModuleModelCache();
        });
        services.AddTasselliModuleDbContext<SharedContext>();
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateScopes = true,
                ValidateOnBuild = true,
            }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        IModuleDbContextFactory factory =
            scope.ServiceProvider.GetRequiredService<IModuleDbContextFactory>();
        await using (DbContext first = await factory.CreateDbContextAsync())
        {
            await first.Database.EnsureCreatedAsync();
            first.Set<Note>().Add(new Note { Id = 1 });
            await first.SaveChangesAsync();
        }
        await using (DbContext second = await factory.CreateDbContextAsync())
        {
            Assert.Single(await second.Set<Note>().ToListAsync());
            await using IDbContextTransaction transaction =
                await second.Database.BeginTransactionAsync();
            second.Set<Note>().Add(new Note { Id = 2 });
            await second.SaveChangesAsync();
            await transaction.RollbackAsync();
        }
        await using DbContext last = await factory.CreateDbContextAsync();
        Assert.Equal(1, await last.Set<Note>().CountAsync());
    }

    private static ModuleModelSet Models(
        ModuleModelContribution first,
        ModuleModelContribution? second = null
    ) => new(second is null ? [first] : [first, second]);

    private sealed class SharedContext(
        DbContextOptions<SharedContext> options,
        ModuleModelSet models
    ) : DbContext(options), IModuleModelContext
    {
        public ModuleModelSet ModuleModels { get; } = models;

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            ModuleModels.ApplyTo(modelBuilder);
    }

    private sealed class ControlContext(
        DbContextOptions<ControlContext> options
    ) : DbContext(options);

    private sealed class DocumentsContext(
        DbContextOptions<DocumentsContext> options
    ) : DbContext(options);

    private sealed class NoteModel : IModuleModel
    {
        public void Configure(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Note>().HasKey(value => value.Id);
            modelBuilder
                .Entity<Note>()
                .Property(value => value.Id)
                .ValueGeneratedNever();
        }
    }

    private sealed class TagModel : IModuleModel
    {
        public void Configure(ModelBuilder modelBuilder) =>
            modelBuilder.Entity<Tag>().HasKey(value => value.Id);
    }

    private sealed class Note
    {
        public int Id { get; set; }
    }

    private sealed class Tag
    {
        public int Id { get; set; }
    }
}
