using Tasselli.Integrations.Tests;

namespace Tasselli.Workflows.Tests;

// The scenarios of SendTests on PostgreSQL, or on SQL Server.
[Trait("Category", "Postgres")]
public sealed class SendServerTests
{
    [PostgresFact]
    public Task What_a_move_sends_is_saved_with_it() =>
        SendScenarios.What_a_move_sends_is_saved_with_it(server: true);

    [PostgresFact]
    public Task The_person_who_made_the_move_is_told_nothing() =>
        SendScenarios.The_person_who_made_the_move_is_told_nothing(
            server: true
        );

    [PostgresFact]
    public Task The_same_effect_twice_sends_twice() =>
        SendScenarios.The_same_effect_twice_sends_twice(server: true);

    [PostgresFact]
    public Task An_empty_recipient_is_skipped_and_counted() =>
        SendScenarios.An_empty_recipient_is_skipped_and_counted(server: true);

    [PostgresFact]
    public Task An_address_the_outbox_refuses_is_skipped() =>
        SendScenarios.An_address_the_outbox_refuses_is_skipped(server: true);

    [PostgresFact]
    public Task Recipients_are_those_after_the_action() =>
        SendScenarios.Recipients_are_those_after_the_action(server: true);

    [PostgresFact]
    public Task A_field_for_conditions_is_never_in_a_text() =>
        SendScenarios.A_field_for_conditions_is_never_in_a_text(server: true);

    [PostgresFact]
    public Task Texts_follow_the_languages_the_host_has_now() =>
        SendScenarios.Texts_follow_the_languages_the_host_has_now(server: true);

    [PostgresFact]
    public Task Moves_do_not_spend_the_budget() =>
        SendScenarios.Moves_do_not_spend_the_budget(server: true);

    [PostgresFact]
    public Task Many_people_cost_no_more_commands() =>
        SendScenarios.Many_people_cost_no_more_commands(server: true);

    [PostgresFact]
    public Task Too_many_people_refuse_the_move() =>
        SendScenarios.Too_many_people_refuse_the_move(server: true);

    [PostgresFact]
    public Task An_action_that_fails_leaves_nothing() =>
        SendScenarios.A_failure_leaves_nothing("action", server: true);

    [PostgresFact]
    public Task A_notification_that_fails_leaves_nothing() =>
        SendScenarios.A_failure_leaves_nothing("notify", server: true);

    [PostgresFact]
    public Task A_mail_that_fails_leaves_nothing() =>
        SendScenarios.A_failure_leaves_nothing("mail", server: true);

    [PostgresFact]
    public Task A_webhook_that_fails_leaves_nothing() =>
        SendScenarios.A_failure_leaves_nothing("webhook", server: true);

    [PostgresFact]
    public Task An_audit_that_fails_leaves_nothing() =>
        SendScenarios.A_failure_leaves_nothing("audit", server: true);

    [PostgresFact]
    public Task A_rollback_takes_back_what_was_sent() =>
        SendScenarios.A_rollback_takes_back_what_was_sent(server: true);

    [PostgresFact]
    public Task Of_two_moves_one_sends() =>
        SendScenarios.Of_two_moves_one_sends(server: true);

    [PostgresFact]
    public Task A_parent_and_a_subtask_have_an_entry_each() =>
        SendScenarios.A_parent_and_a_subtask_have_an_entry_each(server: true);

    [PostgresFact]
    public Task The_entry_of_an_entity_with_a_composite_key() =>
        SendScenarios.The_entry_of_an_entity_with_a_composite_key(server: true);

    [PostgresFact]
    public Task The_entry_of_an_entity_whose_key_the_database_makes() =>
        SendScenarios.The_entry_of_an_entity_whose_key_the_database_makes(
            server: true
        );

    [PostgresFact]
    public Task A_trigger_and_its_actor_in_the_audit() =>
        SendScenarios.A_trigger_and_its_actor_in_the_audit(server: true);

    [PostgresFact]
    public Task A_start_sends_and_a_placement_only_leaves_an_entry() =>
        SendScenarios.A_start_sends_and_a_placement_only_leaves_an_entry(
            server: true
        );

    [PostgresFact]
    public Task A_context_of_another_tenant_is_refused() =>
        SendScenarios.A_context_of_another_tenant_is_refused(server: true);
}
