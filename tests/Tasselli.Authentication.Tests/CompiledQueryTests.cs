using System.Data;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Metadata;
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
        await using PasswordContext direct = Context(retries: false);
        await using PasswordContext again = Context(retries: false);
        await using PasswordContext retrying = Context(retries: true);
        var query = new CompiledQuery<PasswordContext, Func<object>>(() =>
        {
            object made = new();
            return () => made;
        });

        Assert.Same(direct.Model, retrying.Model);
        Assert.Same(query.For(direct), query.For(again));
        Assert.Same(query.For(retrying), query.For(retrying));
        Assert.NotSame(query.For(direct), query.For(retrying));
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

    private static PasswordContext Context(bool retries) =>
        new(
            new DbContextOptionsBuilder<PasswordContext>()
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
