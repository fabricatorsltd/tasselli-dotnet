namespace Tasselli.Workflows.Tests;

public sealed class SendTests
{
    [Fact]
    public Task What_a_move_sends_is_saved_with_it() =>
        SendScenarios.What_a_move_sends_is_saved_with_it(server: false);

    [Fact]
    public Task The_person_who_made_the_move_is_told_nothing() =>
        SendScenarios.The_person_who_made_the_move_is_told_nothing(
            server: false
        );

    [Fact]
    public Task The_same_effect_twice_sends_twice() =>
        SendScenarios.The_same_effect_twice_sends_twice(server: false);

    [Fact]
    public Task An_empty_recipient_is_skipped_and_counted() =>
        SendScenarios.An_empty_recipient_is_skipped_and_counted(server: false);

    [Fact]
    public Task An_address_the_outbox_refuses_is_skipped() =>
        SendScenarios.An_address_the_outbox_refuses_is_skipped(server: false);

    [Fact]
    public Task Recipients_are_those_after_the_action() =>
        SendScenarios.Recipients_are_those_after_the_action(server: false);

    [Fact]
    public Task A_field_for_conditions_is_never_in_a_text() =>
        SendScenarios.A_field_for_conditions_is_never_in_a_text(server: false);

    [Fact]
    public Task Texts_follow_the_languages_the_host_has_now() =>
        SendScenarios.Texts_follow_the_languages_the_host_has_now(
            server: false
        );

    [Fact]
    public Task A_mail_that_replaces_another_refuses_the_move() =>
        SendScenarios.A_mail_that_replaces_another_refuses_the_move(
            server: false
        );

    [Fact]
    public Task Moves_do_not_spend_the_budget() =>
        SendScenarios.Moves_do_not_spend_the_budget(server: false);

    [Fact]
    public Task Many_people_cost_no_more_commands() =>
        SendScenarios.Many_people_cost_no_more_commands(server: false);

    [Fact]
    public Task Too_many_people_refuse_the_move() =>
        SendScenarios.Too_many_people_refuse_the_move(server: false);

    [Theory]
    [InlineData("action")]
    [InlineData("notify")]
    [InlineData("mail")]
    [InlineData("webhook")]
    [InlineData("audit")]
    public Task A_failure_leaves_nothing(string last) =>
        SendScenarios.A_failure_leaves_nothing(last, server: false);

    [Fact]
    public Task A_rollback_takes_back_what_was_sent() =>
        SendScenarios.A_rollback_takes_back_what_was_sent(server: false);

    [Fact]
    public Task Of_two_moves_one_sends() =>
        SendScenarios.Of_two_moves_one_sends(server: false);

    [Fact]
    public Task A_parent_and_a_subtask_have_an_entry_each() =>
        SendScenarios.A_parent_and_a_subtask_have_an_entry_each(server: false);

    [Fact]
    public Task The_entry_of_an_entity_with_a_composite_key() =>
        SendScenarios.The_entry_of_an_entity_with_a_composite_key(
            server: false
        );

    [Fact]
    public Task The_entry_of_an_entity_whose_key_the_database_makes() =>
        SendScenarios.The_entry_of_an_entity_whose_key_the_database_makes(
            server: false
        );

    [Fact]
    public Task A_trigger_and_its_actor_in_the_audit() =>
        SendScenarios.A_trigger_and_its_actor_in_the_audit(server: false);

    [Fact]
    public Task A_start_sends_and_a_placement_only_leaves_an_entry() =>
        SendScenarios.A_start_sends_and_a_placement_only_leaves_an_entry(
            server: false
        );

    [Fact]
    public Task A_context_of_another_tenant_is_refused() =>
        SendScenarios.A_context_of_another_tenant_is_refused(server: false);
}
