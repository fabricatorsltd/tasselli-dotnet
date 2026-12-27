using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Integrations.Tests;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests;

// The scenarios of WorkflowManagementTests on PostgreSQL, or on SQL Server.
[Trait("Category", "Postgres")]
public sealed class WorkflowManagementServerTests
{
    [PostgresFact]
    public Task A_draft_becomes_the_version_in_force() =>
        WorkflowManagementScenarios.A_draft_becomes_the_version_in_force(
            server: true
        );

    [PostgresFact]
    public Task An_old_revision_changes_nothing() =>
        WorkflowManagementScenarios.An_old_revision_changes_nothing(
            server: true
        );

    [PostgresFact]
    public Task Two_publications_at_once() =>
        WorkflowManagementScenarios.Two_publications_at_once(server: true);

    [PostgresFact]
    public Task A_draft_saved_during_a_publication() =>
        WorkflowManagementScenarios.A_draft_saved_during_a_publication(
            server: true
        );

    [PostgresFact]
    public Task A_published_state_that_the_draft_lacks() =>
        WorkflowManagementScenarios.A_published_state_that_the_draft_lacks(
            server: true
        );

    [PostgresFact]
    public Task The_first_workflow_of_a_variant() =>
        WorkflowManagementScenarios.The_first_workflow_of_a_variant(
            server: true
        );

    [PostgresFact]
    public Task A_state_published_beside_a_new_variant() =>
        WorkflowManagementScenarios.A_state_published_beside_a_new_variant(
            server: true
        );

    [PostgresFact]
    public Task A_state_published_beside_a_seed() =>
        WorkflowManagementScenarios.A_state_published_beside_a_seed(
            server: true
        );

    [PostgresFact]
    public Task A_variant_created_twice_at_once() =>
        WorkflowManagementScenarios.A_variant_created_twice_at_once(
            server: true
        );

    [PostgresFact]
    public Task What_cannot_be_created() =>
        WorkflowManagementScenarios.What_cannot_be_created(server: true);

    [PostgresFact]
    public Task Scopes_in_one_shared_database() =>
        WorkflowManagementScenarios.Scopes_in_one_shared_database(server: true);

    [PostgresFact]
    public Task Scopes_in_databases_of_their_own() =>
        WorkflowManagementScenarios.Scopes_in_databases_of_their_own(
            server: true
        );

    [PostgresFact]
    public Task A_publication_with_rows_of_tenants() =>
        WorkflowManagementScenarios.A_publication_with_rows_of_tenants(
            server: true
        );

    [PostgresFact]
    public Task A_seed_keeps_the_draft_of_a_variant() =>
        WorkflowManagementScenarios.A_seed_keeps_the_draft_of_a_variant(
            server: true
        );

    [PostgresFact]
    public Task Two_seeds_over_a_draft() =>
        WorkflowManagementScenarios.Two_seeds_over_a_draft(server: true);

    [PostgresFact]
    public Task A_draft_thrown_away_during_a_seed() =>
        WorkflowManagementScenarios.A_draft_thrown_away_during_a_seed(
            server: true
        );

    [PostgresFact]
    public Task The_audit_of_a_workflow() =>
        WorkflowManagementScenarios.The_audit_of_a_workflow(server: true);

    // The publication is not committed when the removal starts, which waits for it and names its version.
    [PostgresFact]
    public async Task A_removal_during_a_publication()
    {
        var update = new SentUpdate();
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(
                server: true,
                after: services =>
                    services
                        .AddTasselliAuditTrail<MainDb>()
                        .ConfigureDbContext<MainDb>(options =>
                            options.AddInterceptors(update)
                        ),
                seed: false
            );
        using IDisposable actor = host
            .Services.GetRequiredService<IAuditScope>()
            .RunAs(new AuditActor("anna", AuditActorKind.User));
        await host.SeedAsync(WorkflowManagementScenarios.Drawing("new"));
        await using MainDb db = host.Context();
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            await db.Set<WorkflowRecord>()
                .ExecuteUpdateAsync(set =>
                    set.SetProperty(row => row.Version, 2)
                );
            update.Any = true;

            Task<bool> removal = host.WithManagementAsync(async management =>
            {
                await management.RemoveScopeAsync(Helpdesk.Scope, default);
                return true;
            });
            await update.Sent.WaitAsync(TimeSpan.FromMinutes(1));
            Assert.False(removal.IsCompleted);
            await transaction.CommitAsync();
            await removal;
        }

        AuditEntryRecord entry = await db.Set<AuditEntryRecord>()
            .SingleAsync(row => row.ReasonCode == "workflows.removed");
        Assert.Contains(
            "\"name\":\"version\",\"old\":2",
            entry.Payload,
            StringComparison.Ordinal
        );
        Assert.Empty(await db.Set<WorkflowRecord>().ToListAsync());
    }
}
