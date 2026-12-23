using System.Data;
using System.Data.Common;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.Caching.Memory;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// A compiled query is bound to one EF model, while one context type can run
// with several in a process.
public sealed class CompiledQueryTests
{
    [Fact]
    public async Task OneContextTypeReadsSessionsThroughEachOfItsModels()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        SessionGrant grant = await LoginAsync(f);
        Assert.NotNull(await ReadAsync(f.Store, f, grant));

        // The same type again, with every table under another name.
        string path = f.Path + ".renamed";
        PasswordContextFactory renamed = new(
            new DbContextOptionsBuilder<PasswordContext>()
                .UseSqlite("Data Source=" + path + ";Pooling=False")
                .ReplaceService<IModelCustomizer, RenamedTables>()
                .Options
        );
        try
        {
            await using (PasswordContext context = renamed.CreateDbContext())
            {
                await context.Database.EnsureCreatedAsync();
            }
            var store = new EfStrongAuthenticationStore<PasswordContext>(
                renamed,
                f.StateProtector
            );
            Assert.Null(await ReadAsync(store, f, grant));
        }
        finally
        {
            File.Delete(path);
        }

        // And with another provider, whose dialect its statement is in.
        var commands = new NoServer();
        var other = new EfStrongAuthenticationStore<PasswordContext>(
            new PasswordContextFactory(
                new DbContextOptionsBuilder<PasswordContext>()
                    .UseSqlServer("Server=unused.invalid")
                    .AddInterceptors(commands)
                    .Options
            ),
            f.StateProtector
        );
        Assert.Null(await ReadAsync(other, f, grant));
        Assert.Contains(
            "SELECT TOP(2)",
            commands.Text,
            StringComparison.Ordinal
        );

        // The first model still answers.
        Assert.NotNull(await ReadAsync(f.Store, f, grant));
    }

    // Two factories can share a model and not the strategy, and only a
    // retrying one needs its rows buffered.
    [Fact]
    public async Task ARetryingContextDoesNotShareTheQueryOfOneThatDoesNot()
    {
        // The models of the tests beside this one can push a model out of the
        // cache EF shares.
        using var models = new MemoryCache(new MemoryCacheOptions());
        await using PasswordContext direct = Context(models, retries: false);
        await using PasswordContext again = Context(models, retries: false);
        await using PasswordContext retrying = Context(models, retries: true);
        var query = new CompiledQuery<PasswordContext, Func<object>>(() =>
        {
            object made = new();
            return () => made;
        });

        Assert.Same(direct.Model, retrying.Model);
        Assert.Same(query.For(direct), query.For(again));
        Assert.Same(query.For(retrying), query.For(retrying));
        Assert.NotSame(query.For(direct), query.For(retrying));

        // A new strategy says it does not retry inside a running one.
        Func<object> outside = query.For(retrying);
        Func<object> inside = await retrying
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(() => Task.FromResult(query.For(retrying)));
        Assert.Same(outside, inside);
    }

    // A filter on a member of the context reads the context of the call, not
    // the one the query was compiled with.
    [Fact]
    public async Task AQueryFilterUsesTheContextOfTheCall()
    {
        await using var connection = new SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        // The models of the tests beside this one can push a model out of the
        // cache EF shares.
        using var models = new MemoryCache(new MemoryCacheOptions());
        DbContextOptions<Filtered> options =
            new DbContextOptionsBuilder<Filtered>()
                .UseMemoryCache(models)
                .UseSqlite(connection)
                .Options;
        await using var first = new Filtered(options, "a");
        await using var second = new Filtered(options, "b");
        await first.Database.EnsureCreatedAsync();
        first.AddRange(
            new FilteredRow { Id = 1, Tenant = "a" },
            new FilteredRow { Id = 2, Tenant = "b" }
        );
        await first.SaveChangesAsync();
        var query = new CompiledQuery<
            Filtered,
            Func<Filtered, CancellationToken, Task<string?>>
        >(() =>
            EF.CompileAsyncQuery(
                (Filtered context, CancellationToken _) =>
                    context
                        .Set<FilteredRow>()
                        .Select(row => row.Tenant)
                        .SingleOrDefault()
            )
        );

        Assert.Same(first.Model, second.Model);
        Assert.Same(query.For(first), query.For(second));
        Assert.Equal("a", await query.For(first)(first, default));
        Assert.Equal("b", await query.For(second)(second, default));
        Assert.Equal("a", await query.For(first)(first, default));
    }

    [Fact]
    public async Task AnInvalidSubjectAnswersItsOwnCode()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Store.ReadAsync(
                    f.Subject with
                    {
                        UserId = Guid.Empty,
                    },
                    default
                )
            );
        Assert.Equal("Authentication.InvalidInput", error.Code);
    }

    // An unknown login runs the statements of a wrong password, in the same
    // order, so neither the reads nor their cost tells them apart.
    [Fact]
    public async Task AnUnknownLoginRunsTheStatementsOfAWrongPassword()
    {
        var commands = new StoreCommands();
        await using var f = new PasswordFixture(interceptors: [commands]);
        await f.InitializeAsync();
        await f.SeedAsync();
        List<string> runs = [];
        // The first round inserts the limit rows, the second finds them.
        for (int round = 0; round < 2; round++)
        {
            foreach (string login in new[] { "alice@example.com", "nobody" })
            {
                commands.Clear();
                PasswordLoginResult result = await f.LoginAsync(
                    login,
                    "wrong password",
                    network: null
                );
                Assert.Equal(PasswordLoginStatus.Failed, result.Status);
                runs.Add(commands.ToString());
            }
        }

        Assert.Contains(
            "authentication_passwords",
            runs[2],
            StringComparison.Ordinal
        );
        Assert.Equal(runs[0], runs[1]);
        Assert.Equal(runs[2], runs[3]);
    }

    private static PasswordContext Context(IMemoryCache models, bool retries) =>
        new(
            new DbContextOptionsBuilder<PasswordContext>()
                .UseMemoryCache(models)
                .UseSqlite("Data Source=:memory:", sqlite =>
                {
                    if (retries)
                    {
                        sqlite.ExecutionStrategy(value => new RetryingStrategy(
                            value
                        ));
                    }
                })
                .Options
        );

    private static async Task<SessionGrant> LoginAsync(PasswordFixture f)
    {
        await f.SeedAsync();
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult login = await f.LoginAsync(client: client);
        return await f.Sessions.LoginAsync(
            f.Subject,
            login.Proof!.Token,
            InteractiveSessionService.NewRequestId(),
            client
        );
    }

    private static Task<SessionState?> ReadAsync(
        EfStrongAuthenticationStore<PasswordContext> store,
        PasswordFixture f,
        SessionGrant grant
    ) =>
        store.ReadSessionAsync(
            AuthenticationRules.Hash(grant.AccessToken),
            false,
            "test-product",
            new(grant.Session.Profile, grant.Session.ClientId, grant.Binding),
            f.Clock.GetUtcNow(),
            default
        );

    private sealed class Filtered(
        DbContextOptions<Filtered> options,
        string tenant
    ) : DbContext(options)
    {
        public string Tenant { get; } = tenant;

        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder
                .Entity<FilteredRow>()
                .HasQueryFilter(row => row.Tenant == Tenant);
    }

    private sealed class FilteredRow
    {
        public int Id { get; set; }
        public string Tenant { get; set; } = "";
    }

    private sealed class RenamedTables(ModelCustomizerDependencies dependencies)
        : RelationalModelCustomizer(dependencies)
    {
        public override void Customize(
            ModelBuilder modelBuilder,
            DbContext context
        )
        {
            base.Customize(modelBuilder, context);
            foreach (
                IMutableEntityType type in modelBuilder.Model.GetEntityTypes()
            )
            {
                type.SetTableName("renamed_" + type.GetTableName());
            }
        }
    }

    // Answers every read with no rows and opens no connection.
    private sealed class NoServer
        : DbCommandInterceptor,
            IDbConnectionInterceptor
    {
        public string Text { get; private set; } = "";

        public ValueTask<InterceptionResult> ConnectionOpeningAsync(
            DbConnection connection,
            ConnectionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => ValueTask.FromResult(InterceptionResult.Suppress());

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            Text = command.CommandText;
            using var none = new DataTable();
            return ValueTask.FromResult(
                InterceptionResult<DbDataReader>.SuppressWithResult(
                    none.CreateDataReader()
                )
            );
        }
    }
}
