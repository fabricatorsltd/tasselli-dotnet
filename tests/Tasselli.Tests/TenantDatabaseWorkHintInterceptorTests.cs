using System.Data.Common;
using System.Runtime.CompilerServices;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Tenancy;
using Xunit;

namespace Tasselli.Tests;

// When TenantDatabaseWorkHintInterceptor drops a pending hint: a failed save
// outside a transaction drops it, one inside keeps it for the commit, and a
// rollback or a failed commit drops it. A dropped hint shows up on the next
// save of the same context, which would otherwise send it.
public sealed class TenantDatabaseWorkHintInterceptorTests
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task A_synchronous_commit_hints_only_after_the_transaction_commits()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open())
        {
#pragma warning disable CA1849
            using IDbContextTransaction transaction =
                context.Database.BeginTransaction();
            context.Add(new WorkRow());
            context.SaveChanges();
            Assert.Equal(0, await database.StartedAsync());
            transaction.Commit();
#pragma warning restore CA1849
        }

        Assert.Equal(1, await database.StartedAsync());
    }

    [Fact]
    public async Task A_failed_synchronous_save_outside_a_transaction_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();
        Guid taken = await database.SeedAsync();

        await using (WorkContext context = database.Open())
        {
            context.Add(new WorkRow { Id = taken });
#pragma warning disable CA1849
            Assert.Throws<DbUpdateException>(() => context.SaveChanges());
            context.ChangeTracker.Clear();
            context.Add(new OtherRow());
            context.SaveChanges();
#pragma warning restore CA1849
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    [Fact]
    public async Task A_failed_save_outside_a_transaction_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();
        Guid taken = await database.SeedAsync();

        await using (WorkContext context = database.Open())
        {
            context.Add(new WorkRow { Id = taken });
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                context.SaveChangesAsync()
            );
            context.ChangeTracker.Clear();
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    [Fact]
    public async Task A_failed_synchronous_save_inside_a_transaction_keeps_the_hint_for_the_commit()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();
        Guid taken = await database.SeedAsync();

        await using (WorkContext context = database.Open())
        {
#pragma warning disable CA1849
            using IDbContextTransaction transaction =
                context.Database.BeginTransaction();
            context.Add(new WorkRow());
            context.SaveChanges();
            var duplicate = new WorkRow { Id = taken };
            context.Add(duplicate);
            Assert.Throws<DbUpdateException>(() => context.SaveChanges());
            context.Entry(duplicate).State = EntityState.Detached;
            transaction.Commit();
#pragma warning restore CA1849
        }

        Assert.Equal(1, await database.StartedAsync());
        Assert.Equal(2, await database.CountAsync());
    }

    [Fact]
    public async Task A_failed_save_inside_a_transaction_keeps_the_hint_for_the_commit()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();
        Guid taken = await database.SeedAsync();

        await using (WorkContext context = database.Open())
        {
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            context.Add(new WorkRow());
            await context.SaveChangesAsync();
            var duplicate = new WorkRow { Id = taken };
            context.Add(duplicate);
            await Assert.ThrowsAsync<DbUpdateException>(() =>
                context.SaveChangesAsync()
            );
            context.Entry(duplicate).State = EntityState.Detached;
            await transaction.CommitAsync();
        }

        Assert.Equal(1, await database.StartedAsync());
        Assert.Equal(2, await database.CountAsync());
    }

    [Fact]
    public async Task A_synchronous_rollback_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open())
        {
#pragma warning disable CA1849
            using (
                IDbContextTransaction transaction =
                    context.Database.BeginTransaction()
            )
            {
                context.Add(new WorkRow());
                context.SaveChanges();
                transaction.Rollback();
            }
            context.Add(new OtherRow());
            context.SaveChanges();
#pragma warning restore CA1849
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    [Fact]
    public async Task A_rollback_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open())
        {
            await using (
                IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync()
            )
            {
                context.Add(new WorkRow());
                await context.SaveChangesAsync();
                await transaction.RollbackAsync();
            }
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    [Fact]
    public async Task A_transaction_disposed_without_a_commit_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open())
        {
            await using (
                IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync()
            )
            {
                context.Add(new WorkRow());
                await context.SaveChangesAsync();
            }
            context.ChangeTracker.Clear();
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await database.StartedAsync());
        Assert.Equal(0, await database.CountAsync());
    }

    [Fact]
    public async Task A_transaction_disposed_without_a_commit_leaves_no_hint_for_the_next_commit()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open())
        {
            await using (
                IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync()
            )
            {
                context.Add(new WorkRow());
                await context.SaveChangesAsync();
            }
            context.ChangeTracker.Clear();
            await using IDbContextTransaction next =
                await context.Database.BeginTransactionAsync();
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
            await next.CommitAsync();
        }

        Assert.Equal(0, await database.StartedAsync());
        Assert.Equal(0, await database.CountAsync());
    }

    [Fact]
    public async Task A_failed_synchronous_commit_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open(new FailingCommit()))
        {
#pragma warning disable CA1849
            using (
                IDbContextTransaction transaction =
                    context.Database.BeginTransaction()
            )
            {
                context.Add(new WorkRow());
                context.SaveChanges();
                Assert.Throws<InvalidOperationException>(() =>
                    transaction.Commit()
                );
            }
            context.Add(new OtherRow());
            context.SaveChanges();
#pragma warning restore CA1849
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    [Fact]
    public async Task A_failed_commit_drops_the_hint()
    {
        await using HintDatabase database = await HintDatabase.CreateAsync();

        await using (WorkContext context = database.Open(new FailingCommit()))
        {
            await using (
                IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync()
            )
            {
                context.Add(new WorkRow());
                await context.SaveChangesAsync();
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    transaction.CommitAsync()
                );
            }
            context.Add(new OtherRow());
            await context.SaveChangesAsync();
        }

        Assert.Equal(0, await database.StartedAsync());
    }

    private sealed class HintDatabase : IAsyncDisposable
    {
        private readonly SqliteConnection _connection = new(
            "Data Source=:memory:"
        );
        private readonly TenantDatabasePasses _passes;
        private readonly TenantDatabaseWorkHintInterceptor<WorkRow> _interceptor;

        private HintDatabase()
        {
            var router = new OneRouter();
            _passes = new TenantDatabasePasses(
                router,
                new() { IdleInterval = TimeSpan.FromMinutes(5) },
                (_, _) => ValueTask.FromResult(false),
                NullLogger.Instance,
                new FrozenClock()
            );
            _interceptor = new TenantDatabaseWorkHintInterceptor<WorkRow>(
                router,
                _passes
            );
        }

        // The first pass runs at discovery; with a frozen clock the database
        // is then never due again unless a hint arrives.
        public static async Task<HintDatabase> CreateAsync()
        {
            var database = new HintDatabase();
            await database._connection.OpenAsync();
            await using (WorkContext context = database.Plain())
            {
                await context.Database.EnsureCreatedAsync();
            }
            Assert.Equal(1, await database.StartedAsync());
            Assert.Equal(0, await database.StartedAsync());
            return database;
        }

        public WorkContext Open(params IInterceptor[] more) =>
            new(
                new DbContextOptionsBuilder<WorkContext>()
                    .UseSqlite(_connection)
                    .AddInterceptors([.. more, _interceptor])
                    .Options
            );

        // A committed row whose key a later insert collides with.
        public async Task<Guid> SeedAsync()
        {
            var row = new WorkRow();
            await using WorkContext context = Plain();
            context.Add(row);
            await context.SaveChangesAsync();
            return row.Id;
        }

        public async Task<int> StartedAsync()
        {
            IReadOnlyList<Task> started = await _passes.StartDueAsync(default);
            await Task.WhenAll(started).WaitAsync(Wait);
            return started.Count;
        }

        public async Task<int> CountAsync()
        {
            await using WorkContext context = Plain();
            return await context.Set<WorkRow>().CountAsync();
        }

        public ValueTask DisposeAsync() => _connection.DisposeAsync();

        private WorkContext Plain() =>
            new(
                new DbContextOptionsBuilder<WorkContext>()
                    .UseSqlite(_connection)
                    .Options
            );
    }

    private sealed class FailingCommit : DbTransactionInterceptor
    {
        public override InterceptionResult TransactionCommitting(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result
        ) => throw new InvalidOperationException("Commit refused.");

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => throw new InvalidOperationException("Commit refused.");
    }

    private sealed class OneRouter : ITenantDatabaseRouter
    {
        public TenantDatabase AccountDatabase => new(0);

        public ValueTask<TenantDatabase?> ForScopeAsync(
            string scope,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<TenantDatabase?>(null);

        public ValueTask<TenantDatabase?> ForIndexAsync(
            short index,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult<TenantDatabase?>(
                index == 0 ? new TenantDatabase(0) : null
            );

        public async IAsyncEnumerable<TenantDatabase> AllAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.Yield();
            yield return new TenantDatabase(0);
        }

        public ValueTask<short?> IndexOfAsync(
            DbContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult<short?>(0);

        public ValueTask<DbContext> OpenAsync(
            TenantDatabase database,
            TenantDatabaseAccess access,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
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
            modelBuilder.Entity<WorkRow>().ToTable("hint_work_rows");
            modelBuilder.Entity<OtherRow>().ToTable("hint_other_rows");
        }
    }

    private sealed class WorkRow
    {
        public Guid Id { get; set; } = Guid.NewGuid();
    }

    private sealed class OtherRow
    {
        public Guid Id { get; set; } = Guid.NewGuid();
    }
}
