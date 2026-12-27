using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowManagementTests
{
    [Fact]
    public Task A_draft_becomes_the_version_in_force() =>
        WorkflowManagementScenarios.A_draft_becomes_the_version_in_force(
            server: false
        );

    [Fact]
    public Task An_old_revision_changes_nothing() =>
        WorkflowManagementScenarios.An_old_revision_changes_nothing(
            server: false
        );

    [Fact]
    public Task Two_publications_at_once() =>
        WorkflowManagementScenarios.Two_publications_at_once(server: false);

    [Fact]
    public Task A_draft_saved_during_a_publication() =>
        WorkflowManagementScenarios.A_draft_saved_during_a_publication(
            server: false
        );

    [Fact]
    public Task A_published_state_that_the_draft_lacks() =>
        WorkflowManagementScenarios.A_published_state_that_the_draft_lacks(
            server: false
        );

    [Fact]
    public Task The_first_workflow_of_a_variant() =>
        WorkflowManagementScenarios.The_first_workflow_of_a_variant(
            server: false
        );

    [Fact]
    public Task A_state_published_beside_a_new_variant() =>
        WorkflowManagementScenarios.A_state_published_beside_a_new_variant(
            server: false
        );

    [Fact]
    public Task A_state_published_beside_a_seed() =>
        WorkflowManagementScenarios.A_state_published_beside_a_seed(
            server: false
        );

    [Fact]
    public Task A_variant_created_twice_at_once() =>
        WorkflowManagementScenarios.A_variant_created_twice_at_once(
            server: false
        );

    [Fact]
    public Task What_cannot_be_created() =>
        WorkflowManagementScenarios.What_cannot_be_created(server: false);

    [Fact]
    public Task Scopes_in_one_shared_database() =>
        WorkflowManagementScenarios.Scopes_in_one_shared_database(
            server: false
        );

    [Fact]
    public Task Scopes_in_databases_of_their_own() =>
        WorkflowManagementScenarios.Scopes_in_databases_of_their_own(
            server: false
        );

    [Fact]
    public Task A_publication_with_rows_of_tenants() =>
        WorkflowManagementScenarios.A_publication_with_rows_of_tenants(
            server: false
        );

    [Fact]
    public Task A_seed_keeps_the_draft_of_a_variant() =>
        WorkflowManagementScenarios.A_seed_keeps_the_draft_of_a_variant(
            server: false
        );

    [Fact]
    public Task Two_seeds_over_a_draft() =>
        WorkflowManagementScenarios.Two_seeds_over_a_draft(server: false);

    [Fact]
    public Task A_draft_thrown_away_during_a_seed() =>
        WorkflowManagementScenarios.A_draft_thrown_away_during_a_seed(
            server: false
        );

    [Fact]
    public Task The_audit_of_a_workflow() =>
        WorkflowManagementScenarios.The_audit_of_a_workflow(server: false);

    [Fact]
    public Task A_commit_whose_answer_is_lost() =>
        WorkflowManagementScenarios.A_commit_whose_answer_is_lost();

    [Theory]
    [InlineData("5")]
    [InlineData("[]")]
    [InlineData("\"text\"")]
    [InlineData("{\"states\":\"\\ud800\"}")]
    [InlineData("{\"\\udc00\":1}")]
    public async Task A_definition_that_nobody_could_read_again_is_not_saved(
        string definition
    )
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(server: false);
        Guid id = await WorkflowManagementScenarios.OnlyAsync(host);

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () =>
                    WorkflowManagementScenarios.SaveAsync(
                        host,
                        id,
                        0,
                        definition
                    ),
                () => host.SeedAsync(definition, "bug"),
            }
        )
        {
            WorkflowException refused =
                await Assert.ThrowsAsync<WorkflowException>(call);
            Assert.Equal(
                (WorkflowProblems.Malformed, "$"),
                (refused.Problems[0].Code, refused.Problems[0].Path)
            );
        }
        Assert.Null(
            (await WorkflowManagementScenarios.GetAsync(host, id)).Draft
        );
    }

    [Fact]
    public async Task The_size_and_the_depth_of_a_draft_have_a_limit()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(server: false);
        Guid id = await WorkflowManagementScenarios.OnlyAsync(host);
        static string Sized(int bytes) =>
            "{\"x\":\"" + new string('a', bytes - 8) + "\"}";
        static string Deep(int levels) =>
            string.Concat(Enumerable.Repeat("{\"x\":", levels - 1))
            + "{}"
            + new string('}', levels - 1);

        WorkflowDetail saved = await WorkflowManagementScenarios.SaveAsync(
            host,
            id,
            0,
            Sized(WorkflowLimits.MaximumBytes)
        );
        Assert.Equal(WorkflowProblems.Malformed, saved.Draft!.Problems[0].Code);
        WorkflowException refused = await Assert.ThrowsAsync<WorkflowException>(
            () =>
                WorkflowManagementScenarios.SaveAsync(
                    host,
                    id,
                    1,
                    Sized(WorkflowLimits.MaximumBytes + 1)
                )
        );
        WorkflowProblem problem = Assert.Single(refused.Problems);
        Assert.Equal(
            (WorkflowProblems.TooLarge, (int?)WorkflowLimits.MaximumBytes),
            (problem.Code, problem.Max)
        );

        await WorkflowManagementScenarios.SaveAsync(host, id, 1, Deep(32));
        Assert.Equal(
            Deep(32),
            (
                await WorkflowManagementScenarios.GetAsync(host, id)
            ).Draft!.Definition.GetRawText()
        );
        refused = await Assert.ThrowsAsync<WorkflowException>(() =>
            WorkflowManagementScenarios.SaveAsync(host, id, 2, Deep(33))
        );
        Assert.Equal(WorkflowProblems.Malformed, refused.Problems[0].Code);
    }

    // What the application no longer has shows in the version in force, and an unreadable one does not stop the page.
    [Fact]
    public async Task The_version_in_force_has_problems_too()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(server: false);
        Guid id = await WorkflowManagementScenarios.OnlyAsync(host);
        await host.PublishAsync(
            Helpdesk.Definition(
                Helpdesk.Go("", """{ "permission": "helpdesk.gone" }""")
            ),
            2
        );
        Assert.Equal(
            [
                "Workflows.Problem.UnknownPermission $.transitions[4].who[0].permission",
            ],
            WorkflowManagementScenarios.Problems(
                (await WorkflowManagementScenarios.GetAsync(host, id)).Current
            )
        );

        await host.PublishAsync("""{ "later": true }""", 3);
        await WorkflowManagementScenarios.SaveAsync(
            host,
            id,
            0,
            WorkflowManagementScenarios.Drawing("new")
        );
        WorkflowDetail detail = await WorkflowManagementScenarios.GetAsync(
            host,
            id
        );
        Assert.Equal(
            ["Workflows.Problem.Malformed $.later"],
            WorkflowManagementScenarios.Problems(detail.Current)
        );
        // Which states it published is not known, so nothing is published over it.
        Assert.Equal(
            WorkflowErrors.Broken,
            await WorkflowScenarios.CodeAsync(() =>
                WorkflowManagementScenarios.PublishAsync(host, id, 1)
            )
        );
    }

    [Fact]
    public async Task What_the_editor_can_offer()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(
                server: false,
                after: services =>
                    services.AddSingleton<IWorkflowVariants>(
                        new TestVariants()
                    ),
                options: options =>
                {
                    options.MaximumWorkflows = 7;
                    options.Languages.Add("en");
                }
            );
        await host.WithManagementAsync(async management =>
        {
            Assert.Equal(["ticket", "order"], management.Kinds);
            WorkflowKindInfo ticket = await management.KindAsync(
                Helpdesk.Scope,
                "ticket",
                "bug",
                default
            );
            Assert.Equal(7, ticket.MaximumWorkflows);
            Assert.Equal(["en"], ticket.Languages);
            Assert.Equal(["bug", "task"], ticket.Variants.Select(v => v.Key));
            Assert.Equal(["lead"], ticket.Roles.Select(role => role.Key));
            Assert.Contains(ticket.Fields, field => field.Key == "custom.size");
            Assert.Equal(
                "Printers of " + Helpdesk.Scope,
                ticket
                    .Fields.Single(field => field.Key == "category")
                    .Options[0]
                    .Label.In(null)
            );
            WorkflowKindInfo order = await management.KindAsync(
                Helpdesk.Scope,
                "order",
                "bug",
                default
            );
            Assert.False(order.StartEffects);
            foreach (
                (string kind, string? variant, string code) in new[]
                {
                    ("unknown", null, WorkflowErrors.NotFound),
                    ("ticket", "a b", WorkflowErrors.InvalidRequest),
                }
            )
            {
                Assert.Equal(
                    code,
                    await WorkflowScenarios.CodeAsync(() =>
                        management.KindAsync(
                            Helpdesk.Scope,
                            kind,
                            variant,
                            default
                        )
                    )
                );
            }
            return true;
        });
    }

    // The order of the first publication of a variant, or the two could wait for each other.
    [Fact]
    public async Task A_removal_holds_the_workflow_without_variant_first()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(server: false);
        await WorkflowManagementScenarios.CreateAsync(host, "bug");
        host.Commands.Clear();

        await host.WithManagementAsync(async management =>
        {
            await management.RemoveScopeAsync(Helpdesk.Scope, default);
            return true;
        });

        string[] held =
        [
            .. host.Commands.Where(command =>
                command.Contains("UPDATE", StringComparison.Ordinal)
            ),
        ];
        Assert.Equal(2, held.Length);
        Assert.Contains("\"Variant\" = ''", held[0], StringComparison.Ordinal);
        Assert.Contains("\"Variant\" <> ''", held[1], StringComparison.Ordinal);
    }
}
