namespace Tasselli.Workflows.Tests;

public sealed class WorkflowStoreTests
{
    [Fact]
    public Task Two_moves_at_the_same_time() =>
        WorkflowScenarios.Two_moves_at_the_same_time(server: false);

    [Fact]
    public Task A_lost_race_through_SaveChanges() =>
        WorkflowScenarios.A_lost_race_through_SaveChanges(server: false);

    [Fact]
    public Task A_publication_between_the_read_and_the_save() =>
        WorkflowScenarios.A_publication_between_the_read_and_the_save(
            server: false
        );

    [Fact]
    public Task A_restored_database() =>
        WorkflowScenarios.A_restored_database(server: false);

    [Fact]
    public Task A_parent_and_a_subtask_in_one_save() =>
        WorkflowScenarios.A_parent_and_a_subtask_in_one_save(server: false);

    [Fact]
    public Task A_state_changed_directly() =>
        WorkflowScenarios.A_state_changed_directly(server: false);

    [Fact]
    public Task A_rollback_leaves_nothing() =>
        WorkflowScenarios.A_rollback_leaves_nothing(server: false);

    [Fact]
    public Task A_seed_called_by_two_nodes_at_once() =>
        WorkflowScenarios.A_seed_called_by_two_nodes_at_once(server: false);

    [Fact]
    public Task Scopes_and_variants_that_differ_only_in_case() =>
        WorkflowScenarios.Scopes_and_variants_that_differ_only_in_case(
            server: false
        );

    [Fact]
    public Task Entities_by_the_meaning_of_their_state() =>
        WorkflowScenarios.Entities_by_the_meaning_of_their_state(server: false);

    [Fact]
    public Task Rows_of_a_tenant_in_one_database() =>
        WorkflowScenarios.Rows_of_a_tenant_in_one_database(server: false);

    [Fact]
    public Task The_audit_trail_saves_again_inside_a_save_before_the_check() =>
        WorkflowScenarios.The_audit_trail_saves_again_inside_a_save(
            server: false,
            auditFirst: true
        );

    [Fact]
    public Task The_audit_trail_saves_again_inside_a_save_after_the_check() =>
        WorkflowScenarios.The_audit_trail_saves_again_inside_a_save(
            server: false,
            auditFirst: false
        );

    [Fact]
    public Task A_generated_key() =>
        WorkflowScenarios.A_generated_key(server: false);

    [Fact]
    public Task The_limit_of_one_scope_leaves_the_others_alone() =>
        WorkflowScenarios.The_limit_of_one_scope_leaves_the_others_alone(
            server: false
        );

    [Fact]
    public Task A_reloaded_entity_does_not_end_the_move() =>
        WorkflowScenarios.A_reloaded_entity_does_not_end_the_move(
            server: false
        );

    [Fact]
    public Task A_savepoint_takes_a_move_back() =>
        WorkflowScenarios.A_savepoint_takes_a_move_back(server: false);
}
