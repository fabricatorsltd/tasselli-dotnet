using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowManagementScenarios;
using static Tasselli.Workflows.Tests.WorkflowWriterScenarios;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowWriterTests
{
    [Fact]
    public Task A_rollback_leaves_no_version_anywhere() =>
        WorkflowWriterScenarios.A_rollback_leaves_no_version_anywhere(
            server: false
        );

    [Fact]
    public Task A_seed_commits_with_the_rows_of_the_caller() =>
        WorkflowWriterScenarios.A_seed_commits_with_the_rows_of_the_caller(
            server: false
        );

    [Fact]
    public Task A_seed_keeps_the_draft_of_a_variant() =>
        WorkflowWriterScenarios.A_seed_keeps_the_draft_of_a_variant(
            server: false
        );

    [Fact]
    public Task A_lost_publication_leaves_the_rest() =>
        WorkflowWriterScenarios.A_lost_publication_leaves_the_rest(
            server: false
        );

    [Fact]
    public Task A_failure_takes_the_whole_publication_back() =>
        WorkflowWriterScenarios.A_failure_takes_the_whole_publication_back(
            server: false
        );

    [Fact]
    public Task A_failed_save_leaves_nothing_to_save() =>
        WorkflowWriterScenarios.A_failed_save_leaves_nothing_to_save(
            server: false
        );

    [Fact]
    public Task A_publication_leaves_no_savepoint() =>
        WorkflowWriterScenarios.A_publication_leaves_no_savepoint(
            server: false
        );

    [Fact]
    public Task A_savepoint_takes_a_publication_back() =>
        WorkflowWriterScenarios.A_savepoint_takes_a_publication_back(
            server: false
        );

    [Theory]
    [InlineData("none")]
    [InlineData("scope")]
    [InlineData("no savepoints")]
    public Task Where_nothing_is_published(string how) =>
        WorkflowWriterScenarios.Where_nothing_is_published(how, server: false);

    // The checks of IWorkflowManagement, and the one of IWorkflows on the database.
    [Fact]
    public async Task What_is_refused_writes_nothing()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server: false,
            after: services =>
                services.AddSingleton<ITenantDatabaseRouter>(
                    provider => new FakeTenantRouter(0, 1)
                    {
                        Scope = scope => (short?)(scope == Scope ? 0 : 1),
                        Open = (_, _, _) =>
                            ValueTask.FromResult<DbContext>(
                                provider
                                    .GetRequiredService<
                                        IDbContextFactory<MainDb>
                                    >()
                                    .CreateDbContext()
                            ),
                        IndexOf = _ => ValueTask.FromResult<short?>(0),
                    }
                )
        );
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new"));
        await using MainDb db = host.Context();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        db.Add(new Note { CompanyId = Company, Text = "waiting" });

        foreach (
            (string code, Func<Task> call) in new (string, Func<Task>)[]
            {
                (WorkflowErrors.WrongStore, async () =>
                    await PublishAsync(host, db, id, 1, Other)
                ),
                (WorkflowErrors.WrongStore, async () =>
                    await SeedAsync(host, db, Drawing("new"), scope: Other)
                ),
                (WorkflowErrors.NotFound, async () =>
                    await PublishAsync(host, db, Guid.NewGuid(), 1)
                ),
                (WorkflowErrors.DraftChanged, async () =>
                    await PublishAsync(host, db, id, 0)
                ),
                (WorkflowErrors.Invalid, async () =>
                    await PublishAsync(host, db, id, 1)
                ),
                (WorkflowErrors.Invalid, async () =>
                    await SeedAsync(host, db, Drawing("new"), "bug")
                ),
            }
        )
        {
            Assert.Equal(code, await CodeAsync(call));
        }
        await Assert.ThrowsAsync<ArgumentException>(() =>
            SeedAsync(host, db, Drawing("new"), "bug", kind: "order")
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            SeedAsync(host, db, Drawing("new"), "a b")
        );

        Assert.Equal(
            EntityState.Added,
            Assert.Single(db.ChangeTracker.Entries()).State
        );
    }

    // A move waits in the context: it is saved with its effects, and a lost race is told as SaveAsync tells it.
    [Fact]
    public async Task A_move_of_the_caller_is_saved_first()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync();
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Definition(Go("")));
        foreach (bool changed in new[] { true, false })
        {
            Guid ticket = await host.TicketAsync();
            await host.WorkAsync(async workflows =>
            {
                await using MainDb db = host.Context();
                await using IDbContextTransaction transaction =
                    await db.Database.BeginTransactionAsync();
                await workflows.MoveAsync(
                    db,
                    await db.Set<Ticket>().SingleAsync(row => row.Id == ticket),
                    "wait",
                    Anna,
                    null,
                    default
                );
                if (changed)
                {
                    await db.Set<Ticket>()
                        .Where(row => row.Id == ticket)
                        .ExecuteUpdateAsync(set =>
                            set.SetProperty(row => row.State, "closed")
                        );
                    Assert.Equal(
                        WorkflowErrors.Changed,
                        await CodeAsync(() => PublishAsync(host, db, id, 1))
                    );
                    return;
                }
                await PublishAsync(host, db, id, 1);
                await transaction.CommitAsync();
            });
            Assert.Equal(
                changed ? "new" : "waiting",
                (await host.StoredAsync(ticket)).State
            );
            Assert.Equal(
                changed ? 1 : 2,
                (await GetAsync(host, id)).Summary.Version!.Number
            );
        }
    }

    [Fact]
    public async Task An_action_publishes_nothing()
    {
        HelpdeskHost<MainDb>? running = null;
        Guid id = default;
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Seed = false,
                    Before = services =>
                        services.AddSingleton(
                            new ScriptBody(context =>
                            {
                                running!.Commands.Clear();
                                return PublishAsync(
                                    running,
                                    (MainDb)context.Db,
                                    id,
                                    1
                                );
                            })
                        ),
                }
            );
        running = host;
        await host.SeedAsync(Definition(Go("""{ "action": "script" }""")));
        id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Definition());
        Guid ticket = await host.TicketAsync();

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            Ticket row = await db.Set<Ticket>()
                .SingleAsync(item => item.Id == ticket);
            Assert.Contains(
                "An action of a workflow cannot save",
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        workflows.MoveAsync(db, row, "go", Anna, null, default)
                    )
                ).Message
            );
            Assert.Empty(host.Commands);
            await transaction.CommitAsync();
        });

        Assert.Equal(1, (await GetAsync(host, id)).Summary.Version!.Number);
    }
}
