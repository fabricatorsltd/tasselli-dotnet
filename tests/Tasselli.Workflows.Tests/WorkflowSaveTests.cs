using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

// How a save can end, and what the context may do after it.
public sealed class WorkflowSaveTests
{
    [Fact]
    public async Task A_stopped_save_is_not_taken_for_a_move_of_someone_else()
    {
        var stop = new SaveStep();
        await using HelpdeskHost<MainDb> host = await StartAsync(stop);
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            stop.Next = () => throw new TimeoutException();
            await Assert.ThrowsAsync<TimeoutException>(() =>
                db.SaveChangesAsync()
            );
            await MoveAsync(host, id, "close");
            await db.Entry(ticket).ReloadAsync();

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });
        Assert.Single(await host.NotesAsync());
    }

    [Fact]
    public async Task A_stopped_save_of_a_deletion_leaves_nothing_to_store()
    {
        var stop = new SaveStep();
        await using HelpdeskHost<MainDb> host = await StartAsync(stop);
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            db.Remove(ticket);
            stop.Next = () => throw new TimeoutException();
            await Assert.ThrowsAsync<TimeoutException>(() =>
                db.SaveChangesAsync()
            );
            db.Entry(ticket).State = EntityState.Detached;

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });
        Assert.Empty(await host.NotesAsync());
        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    [Fact]
    public async Task A_cancelled_save_blocks_the_context()
    {
        using var source = new CancellationTokenSource();
        var step = new SaveStep();
        await using HelpdeskHost<MainDb> host = await StartAsync(step);
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            step.Next = source.Cancel;
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                db.SaveChangesAsync(source.Token)
            );

            // Known at once, before another save.
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.ViewAsync(db, ticket, Anna, null, default)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
            db.ChangeTracker.Clear();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "close",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
        });
        Assert.Single(await host.NotesAsync());
    }

    [Fact]
    public async Task Changes_accepted_after_the_save_end_the_move()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowScenarios.StartAsync();
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);

            // As in a strategy that runs the whole transaction again.
            await using (
                IDbContextTransaction lost =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
                await lost.RollbackAsync();
            }
            await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
            db.ChangeTracker.AcceptAllChanges();

            WorkflowMove? again = await workflows.TriggerAsync(
                db,
                ticket,
                "answered",
                Job,
                default
            );
            Assert.Equal(("closed", "new"), (again!.From, again.To));
            await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
            db.ChangeTracker.AcceptAllChanges();
            ticket.Subject = "Later";
            await db.SaveChangesAsync();
            Assert.DoesNotContain(db.ChangeTracker.Entries(), entry =>
                entry.Entity is WorkflowVersionRecord
            );
        });
        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("new", "Later"), (stored.State, stored.Subject));
        Assert.Single(await host.NotesAsync());
    }

    [Fact]
    public async Task Changes_that_were_never_accepted_do_not_end_the_move()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowScenarios.StartAsync();
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            await using (
                IDbContextTransaction lost =
                    await db.Database.BeginTransactionAsync()
            )
            {
                await db.SaveChangesAsync(acceptAllChangesOnSuccess: false);
                await lost.RollbackAsync();
            }
            await MoveAsync(host, id, "close");
            await db.Entry(ticket).ReloadAsync();

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });
        Assert.Single(await host.NotesAsync());
    }

    [Fact]
    public async Task A_move_under_a_retrying_strategy_is_stored_once()
    {
        var commit = new FailingCommit();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options
                                .UseSqlite(sqlite =>
                                    sqlite.ExecutionStrategy(
                                        dependencies => new RetryingStrategy(
                                            dependencies
                                        )
                                    )
                                )
                                .AddInterceptors(commit)
                        ),
                }
            );
        Guid first = await host.TicketAsync(change: Closable);
        Guid second = await host.TicketAsync(change: Closable);
        Guid third = await host.TicketAsync();

        commit.Arm();
        await MoveAsync(host, first, "close");
        Assert.False(commit.Armed);
        Assert.Single(await host.NotesAsync());

        // The commit landed and its answer was lost: the retry meets the mail of the caller's own move, or its state.
        commit.Arm(afterCommit: true);
        await Assert.ThrowsAsync<DbUpdateException>(() =>
            MoveAsync(host, second, "close")
        );
        Assert.False(commit.Armed);
        commit.Arm(afterCommit: true);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            // Two rows, so that the save has a transaction to commit.
            (await ReadAsync(db, first)).Subject = "Seen";
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, third),
                "wait",
                Anna,
                null,
                default
            );
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(db, default))
            );
        });
        Assert.False(commit.Armed);
        Assert.Equal("closed", (await host.StoredAsync(second)).State);
        Assert.Equal("waiting", (await host.StoredAsync(third)).State);
        Assert.Equal(2, (await host.NotesAsync()).Length);
    }

    // After a failed save the transaction would keep what was written before the failure.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_transaction_without_savepoints_saves_no_move(
        bool supported
    )
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                        {
                            if (!supported)
                            {
                                options.ReplaceService<
                                    IRelationalTransactionFactory,
                                    NoSavepoints
                                >();
                            }
                        }),
                }
            );
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            db.Database.AutoSavepointsEnabled = !supported;
            Ticket ticket = await ReadAsync(db, id);
            await using (
                IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync()
            )
            {
                Assert.Equal(supported, transaction.SupportsSavepoints);
                // Without a move it is the business of the host.
                ticket.Subject = "Seen";
                await db.SaveChangesAsync();
                await workflows.MoveAsync(
                    db,
                    ticket,
                    "close",
                    Anna,
                    null,
                    default
                );
                host.Commands.Clear();
                foreach (
                    InvalidOperationException error in new[]
                    {
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            () =>
                                workflows.SaveAsync(db, default)
                        ),
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            () =>
                                db.SaveChangesAsync()
                        ),
                        Assert.Throws<InvalidOperationException>(() =>
                            db.SaveChanges()
                        ),
                    }
                )
                {
                    Assert.Contains("AutoSavepointsEnabled", error.Message);
                }
                Assert.Empty(host.Commands);
                await transaction.CommitAsync();
            }
            Ticket stored = await host.StoredAsync(id);
            Assert.Equal(("new", "Seen"), (stored.State, stored.Subject));
            Assert.Empty(await host.NotesAsync());

            // Refused before it wrote, so the context goes on.
            await workflows.SaveAsync(db, default);
        });
        Assert.Equal("closed", (await host.StoredAsync(id)).State);
        Assert.Single(await host.NotesAsync());
    }

    [Theory]
    [InlineData("scope")]
    [InlineData("never")]
    public Task A_lost_race_that_nothing_takes_back(string how) =>
        WorkflowScenarios.A_lost_race_that_nothing_takes_back(
            how,
            server: false
        );

    private static Task<HelpdeskHost<MainDb>> StartAsync(SaveStep step) =>
        HelpdeskHost<MainDb>.CreateAsync(
            new HelpdeskSetup
            {
                After = services =>
                    services.ConfigureDbContext<MainDb>(options =>
                        options.AddInterceptors(step)
                    ),
            }
        );

    // Transactions as those of SQL Server with several active result sets.
    internal sealed class NoSavepoints(
        RelationalTransactionFactoryDependencies dependencies
    ) : RelationalTransactionFactory(dependencies)
    {
        public override RelationalTransaction Create(
            IRelationalConnection connection,
            DbTransaction transaction,
            Guid transactionId,
            IDiagnosticsLogger<DbLoggerCategory.Database.Transaction> logger,
            bool transactionOwned
        ) =>
            new Plain(
                connection,
                transaction,
                transactionId,
                logger,
                transactionOwned,
                Dependencies.SqlGenerationHelper
            );

        private sealed class Plain(
            IRelationalConnection connection,
            DbTransaction transaction,
            Guid transactionId,
            IDiagnosticsLogger<DbLoggerCategory.Database.Transaction> logger,
            bool transactionOwned,
            ISqlGenerationHelper sql
        )
            : RelationalTransaction(
                connection,
                transaction,
                transactionId,
                logger,
                transactionOwned,
                sql
            )
        {
            public override bool SupportsSavepoints => false;
        }
    }

    // Runs something once, after the check of the workflows and before the save writes.
    private sealed class SaveStep : SaveChangesInterceptor
    {
        public Action? Next { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Action? next = Next;
            Next = null;
            next?.Invoke();
            return ValueTask.FromResult(result);
        }
    }
}
