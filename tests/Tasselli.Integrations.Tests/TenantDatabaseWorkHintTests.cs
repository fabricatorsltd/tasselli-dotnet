using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Tenancy;

namespace Tasselli.Integrations.Tests;

// TenantDatabaseWorkHintInterceptor and TenantDatabasePasses on a real
// database: a commit of the watched rows hints its database, a rollback or
// an unwatched row does not, a failing router never fails the save, and a
// running pass loop picks a hinted row up well before its idle interval.
public sealed class TenantDatabaseWorkHintTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(30);

    [Fact]
    public Task ASaveOfWatchedRowsHintsItsDatabaseOnSqlite() =>
        SaveHintsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ASaveOfWatchedRowsHintsItsDatabaseOnTheTestServer() =>
        SaveHintsAsync(postgres: true);

    [Fact]
    public Task ATransactionHintsOnlyWhenItCommitsOnSqlite() =>
        TransactionHintsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task ATransactionHintsOnlyWhenItCommitsOnTheTestServer() =>
        TransactionHintsAsync(postgres: true);

    [Fact]
    public async Task AFailingRouterNeverFailsTheSave()
    {
        await using HintFixture fixture = await HintFixture.CreateAsync(
            postgres: false,
            index: () => throw new InvalidOperationException("No tenant tag.")
        );
        await fixture.IdleAsync();

        await using (WorkContext context = fixture.Create())
        {
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await fixture.StartedAsync());
        Assert.Equal(1, await fixture.CountAsync());
    }

    [Fact]
    public async Task ASynchronousSaveNeverWaitsForAPendingIndexAnswer()
    {
        var answer = new TaskCompletionSource<short?>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        await using HintFixture fixture = await HintFixture.CreateAsync(
            postgres: false,
            index: () => new ValueTask<short?>(answer.Task)
        );
        await fixture.IdleAsync();

        await using (WorkContext context = fixture.Create())
        {
            context.Add(new WorkRow());
#pragma warning disable CA1849
            context.SaveChanges();
#pragma warning restore CA1849
        }
        // The answer arrives after the save returned: no hint is sent.
        answer.SetResult(0);

        Assert.Equal(0, await fixture.StartedAsync());
        Assert.Equal(1, await fixture.CountAsync());
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task RunningPassesPickAHintedRowUpOnTheTestServer()
    {
        await using HintFixture fixture = await HintFixture.CreateAsync(
            postgres: true
        );
        var discovered = new TaskCompletionSource<int>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var handled = new TaskCompletionSource<int>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var passes = new TenantDatabasePasses(
            fixture.Router,
            new()
            {
                // Without the hint the next pass would be a minute away.
                MinimumInterval = TimeSpan.FromMinutes(1),
                IdleInterval = TimeSpan.FromMinutes(2),
            },
            async (database, cancellationToken) =>
            {
                await using DbContext context = await fixture.Router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    cancellationToken
                );
                int done = await context
                    .Set<WorkRow>()
                    .Where(row => !row.Done)
                    .ExecuteUpdateAsync(
                        row => row.SetProperty(value => value.Done, true),
                        cancellationToken
                    );
                if (!discovered.TrySetResult(done) && done > 0)
                {
                    handled.TrySetResult(done);
                }
                return done > 0;
            },
            NullLogger.Instance,
            TimeProvider.System
        );
        var interceptor = new TenantDatabaseWorkHintInterceptor<WorkRow>(
            fixture.Router,
            passes
        );
        using var stop = new CancellationTokenSource();
        Task loop = passes.RunAsync(stop.Token);
        // The first pass runs at discovery and finds nothing; the row is
        // saved only after it, so only the hint can pass the database again.
        Assert.Equal(0, await discovered.Task.WaitAsync(Wait));

        await using (WorkContext context = fixture.Create(interceptor))
        {
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(1, await handled.Task.WaitAsync(Wait));
        await stop.CancelAsync();
        await loop.WaitAsync(Wait);
    }

    private static async Task SaveHintsAsync(bool postgres)
    {
        await using HintFixture fixture = await HintFixture.CreateAsync(
            postgres
        );
        await fixture.IdleAsync();

        await using (WorkContext context = fixture.Create())
        {
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
        }
        Assert.Equal(0, await fixture.StartedAsync());

        await using (WorkContext context = fixture.Create())
        {
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
        }
        Assert.Equal(1, await fixture.StartedAsync());

        await using (WorkContext context = fixture.Create())
        {
            WorkRow row = await context.Set<WorkRow>().SingleAsync();
            row.Done = true;
            // A synchronous save hints too.
#pragma warning disable CA1849
            context.SaveChanges();
#pragma warning restore CA1849
        }
        Assert.Equal(1, await fixture.StartedAsync());
    }

    private static async Task TransactionHintsAsync(bool postgres)
    {
        await using HintFixture fixture = await HintFixture.CreateAsync(
            postgres
        );
        await fixture.IdleAsync();

        await using (WorkContext context = fixture.Create())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
            Assert.Equal(0, await fixture.StartedAsync());
            await transaction.RollbackAsync();
        }
        Assert.Equal(0, await fixture.StartedAsync());
        Assert.Equal(0, await fixture.CountAsync());

        await using (WorkContext context = fixture.Create())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
            Assert.Equal(0, await fixture.StartedAsync());
            await transaction.CommitAsync();
        }
        Assert.Equal(1, await fixture.StartedAsync());
        Assert.Equal(1, await fixture.CountAsync());
    }

    private sealed class HintFixture : IAsyncDisposable
    {
        private readonly bool _postgres;
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-tenancy-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private DbContextOptions<WorkContext> _options = null!;

        public ITenantDatabaseRouter Router { get; private set; } = null!;

        public TenantDatabasePasses Passes { get; private set; } = null!;

        public TenantDatabaseWorkHintInterceptor<WorkRow> Interceptor
        {
            get;
            private set;
        } = null!;

        private HintFixture(bool postgres) => _postgres = postgres;

        public static async Task<HintFixture> CreateAsync(
            bool postgres,
            Func<ValueTask<short?>>? index = null
        )
        {
            var fixture = new HintFixture(postgres);
            var options = new DbContextOptionsBuilder<WorkContext>();
            if (postgres)
            {
                TestServer.Use(options, "tenancy");
            }
            else
            {
                options.UseSqlite(
                    "Data Source=" + fixture._path + ";Pooling=False"
                );
            }
            fixture._options = options.Options;
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IDbContextFactory<WorkContext>>(
                new Factory(fixture)
            );
            services.AddTasselliSingleTenantDatabase<WorkContext>();
            ITenantDatabaseRouter single = services
                .BuildServiceProvider()
                .GetRequiredService<ITenantDatabaseRouter>();
            fixture.Router = index is null
                ? single
                : new AnsweringRouter(single, index);
            fixture.Passes = new TenantDatabasePasses(
                fixture.Router,
                new() { IdleInterval = TimeSpan.FromMinutes(5) },
                (_, _) => ValueTask.FromResult(false),
                NullLogger.Instance,
                new FrozenClock()
            );
            fixture.Interceptor =
                new TenantDatabaseWorkHintInterceptor<WorkRow>(
                    fixture.Router,
                    fixture.Passes
                );
            await using WorkContext context = fixture.Create();
            await context.Database.EnsureCreatedAsync();
            return fixture;
        }

        public WorkContext Create(
            TenantDatabaseWorkHintInterceptor<WorkRow>? interceptor = null
        ) =>
            new(
                new DbContextOptionsBuilder<WorkContext>(_options)
                    .AddInterceptors(interceptor ?? Interceptor)
                    .Options
            );

        // The first pass runs at discovery; with a frozen clock the database
        // is then never due again unless a hint arrives.
        public async Task IdleAsync()
        {
            Assert.Equal(1, await StartedAsync());
            Assert.Equal(0, await StartedAsync());
        }

        public async Task<int> StartedAsync()
        {
            IReadOnlyList<Task> started = await Passes.StartDueAsync(default);
            await Task.WhenAll(started).WaitAsync(Wait);
            return started.Count;
        }

        public async Task<int> CountAsync()
        {
            await using WorkContext context = Create();
            return await context.Set<WorkRow>().CountAsync();
        }

        public async ValueTask DisposeAsync()
        {
            if (_postgres)
            {
                await using WorkContext context = Create();
                await context.Database.EnsureDeletedAsync();
            }
            else
            {
                File.Delete(_path);
            }
        }

        private sealed class Factory(HintFixture fixture)
            : IDbContextFactory<WorkContext>
        {
            public WorkContext CreateDbContext() => new(fixture._options);
        }
    }

    private sealed class AnsweringRouter(
        ITenantDatabaseRouter inner,
        Func<ValueTask<short?>> index
    ) : ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase => inner.AccountDatabase;

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => inner.ForScopeAsync(scope, cancellationToken);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) => inner.ForIndexAsync(index, cancellationToken);

        public IAsyncEnumerable<TenantDatabase> AllAsync(
            CancellationToken cancellationToken
        ) => inner.AllAsync(cancellationToken);

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => index();

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => inner.OpenAsync(database, access, cancellationToken);
    }

    private sealed class FrozenClock : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() =>
            new(2026, 12, 3, 8, 0, 0, TimeSpan.Zero);
    }

    private sealed class WorkContext(DbContextOptions<WorkContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<WorkRow>().ToTable("tenancy_work_rows");
            modelBuilder.Entity<OtherRow>().ToTable("tenancy_other_rows");
        }
    }

    private sealed class WorkRow
    {
        public Guid Id { get; set; } = Guid.NewGuid();

        public bool Done { get; set; }
    }

    private sealed class OtherRow
    {
        public Guid Id { get; set; } = Guid.NewGuid();
    }
}
