using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

// The scenarios of WorkflowStoreTests on PostgreSQL, or on SQL Server.
[Trait("Category", "Postgres")]
public sealed class WorkflowServerTests
{
    [PostgresFact]
    public Task Two_moves_at_the_same_time() =>
        WorkflowScenarios.Two_moves_at_the_same_time(server: true);

    [PostgresFact]
    public Task A_lost_race_through_SaveChanges() =>
        WorkflowScenarios.A_lost_race_through_SaveChanges(server: true);

    [PostgresFact]
    public Task A_publication_between_the_read_and_the_save() =>
        WorkflowScenarios.A_publication_between_the_read_and_the_save(
            server: true
        );

    [PostgresFact]
    public Task A_restored_database() =>
        WorkflowScenarios.A_restored_database(server: true);

    [PostgresFact]
    public Task A_parent_and_a_subtask_in_one_save() =>
        WorkflowScenarios.A_parent_and_a_subtask_in_one_save(server: true);

    [PostgresFact]
    public Task A_state_changed_directly() =>
        WorkflowScenarios.A_state_changed_directly(server: true);

    [PostgresFact]
    public Task A_rollback_leaves_nothing() =>
        WorkflowScenarios.A_rollback_leaves_nothing(server: true);

    [PostgresFact]
    public Task A_seed_called_by_two_nodes_at_once() =>
        WorkflowScenarios.A_seed_called_by_two_nodes_at_once(server: true);

    [PostgresFact]
    public Task Scopes_and_variants_that_differ_only_in_case() =>
        WorkflowScenarios.Scopes_and_variants_that_differ_only_in_case(
            server: true
        );

    [PostgresFact]
    public Task Entities_by_the_meaning_of_their_state() =>
        WorkflowScenarios.Entities_by_the_meaning_of_their_state(server: true);

    [PostgresFact]
    public Task Rows_of_a_tenant_in_one_database() =>
        WorkflowScenarios.Rows_of_a_tenant_in_one_database(server: true);

    [PostgresFact]
    public Task The_audit_trail_saves_again_inside_a_save_before_the_check() =>
        WorkflowScenarios.The_audit_trail_saves_again_inside_a_save(
            server: true,
            auditFirst: true
        );

    [PostgresFact]
    public Task The_audit_trail_saves_again_inside_a_save_after_the_check() =>
        WorkflowScenarios.The_audit_trail_saves_again_inside_a_save(
            server: true,
            auditFirst: false
        );

    [PostgresFact]
    public Task A_generated_key() =>
        WorkflowScenarios.A_generated_key(server: true);

    [PostgresFact]
    public Task The_limit_of_one_scope_leaves_the_others_alone() =>
        WorkflowScenarios.The_limit_of_one_scope_leaves_the_others_alone(
            server: true
        );

    [PostgresFact]
    public Task A_reloaded_entity_does_not_end_the_move() =>
        WorkflowScenarios.A_reloaded_entity_does_not_end_the_move(server: true);

    [PostgresFact]
    public Task A_savepoint_takes_a_move_back() =>
        WorkflowScenarios.A_savepoint_takes_a_move_back(server: true);

    [PostgresFact]
    public Task A_lost_race_in_a_transaction_scope() =>
        WorkflowScenarios.A_lost_race_that_nothing_takes_back(
            "scope",
            server: true
        );

    [PostgresFact]
    public Task A_lost_race_in_an_enlisted_transaction() =>
        WorkflowScenarios.A_lost_race_that_nothing_takes_back(
            "enlisted",
            server: true
        );

    [PostgresFact]
    public Task A_lost_race_without_a_transaction() =>
        WorkflowScenarios.A_lost_race_that_nothing_takes_back(
            "never",
            server: true
        );

    // Both transactions are open: the second save waits for the row until the first commits.
    [PostgresFact]
    public async Task Two_open_transactions_move_one_entity()
    {
        var update = new SentUpdate();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = true,
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options.AddInterceptors(update)
                        ),
                }
            );
        Guid id = await host.TicketAsync(change: Closable);

        await host.WorkAsync(async workflows =>
        {
            await using MainDb first = host.Context();
            await using MainDb second = host.Context();
            await using IDbContextTransaction one =
                await first.Database.BeginTransactionAsync();
            await using IDbContextTransaction two =
                await second.Database.BeginTransactionAsync();
            Ticket mine = await ReadAsync(first, id);
            Ticket theirs = await ReadAsync(second, id);
            await workflows.MoveAsync(
                first,
                mine,
                "close",
                Anna,
                null,
                default
            );
            await workflows.MoveAsync(
                second,
                theirs,
                "close",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(first, default);

            update.Context = second;
            Task<string> lost = CodeAsync(() =>
                workflows.SaveAsync(second, default)
            );
            await update.Sent.WaitAsync(TimeSpan.FromMinutes(1));
            Assert.False(lost.IsCompleted);
            await one.CommitAsync();

            Assert.Equal(WorkflowErrors.Changed, await lost);
        });

        Assert.Single(await host.NotesAsync());
    }
}
