using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowManagementScenarios;
using static Tasselli.Workflows.Tests.WorkflowWriterScenarios;

namespace Tasselli.Workflows.Tests;

// The scenarios of WorkflowWriterTests on PostgreSQL, or on SQL Server, and those that need two open transactions.
[Trait("Category", "Postgres")]
public sealed class WorkflowWriterServerTests
{
    [PostgresFact]
    public Task A_rollback_leaves_no_version_anywhere() =>
        WorkflowWriterScenarios.A_rollback_leaves_no_version_anywhere(
            server: true
        );

    [PostgresFact]
    public Task A_seed_commits_with_the_rows_of_the_caller() =>
        WorkflowWriterScenarios.A_seed_commits_with_the_rows_of_the_caller(
            server: true
        );

    [PostgresFact]
    public Task A_seed_keeps_the_draft_of_a_variant() =>
        WorkflowWriterScenarios.A_seed_keeps_the_draft_of_a_variant(
            server: true
        );

    [PostgresFact]
    public Task A_lost_publication_leaves_the_rest() =>
        WorkflowWriterScenarios.A_lost_publication_leaves_the_rest(
            server: true
        );

    [PostgresFact]
    public Task A_failure_takes_the_whole_publication_back() =>
        WorkflowWriterScenarios.A_failure_takes_the_whole_publication_back(
            server: true
        );

    [PostgresFact]
    public Task A_failed_save_leaves_nothing_to_save() =>
        WorkflowWriterScenarios.A_failed_save_leaves_nothing_to_save(
            server: true
        );

    [PostgresFact]
    public Task A_publication_leaves_no_savepoint() =>
        WorkflowWriterScenarios.A_publication_leaves_no_savepoint(server: true);

    [PostgresFact]
    public Task A_savepoint_takes_a_publication_back() =>
        WorkflowWriterScenarios.A_savepoint_takes_a_publication_back(
            server: true
        );

    [PostgresFact]
    public Task Nothing_is_published_in_a_transaction_scope() =>
        WorkflowWriterScenarios.Where_nothing_is_published(
            "scope",
            server: true
        );

    [PostgresFact]
    public Task Nothing_is_published_in_an_enlisted_transaction() =>
        WorkflowWriterScenarios.Where_nothing_is_published(
            "enlisted",
            server: true
        );

    // The publication of the first caller is not committed when the second one starts, which waits for the row.
    [PostgresFact]
    public async Task Two_open_transactions_publish_one_draft()
    {
        foreach (bool commit in new[] { true, false })
        {
            var update = new SentUpdate();
            await using HelpdeskHost<MainDb> host = await WithAsync(update);
            Guid id = await OnlyAsync(host);
            await SaveAsync(host, id, 0, Drawing("new", "closed", "extra"));
            await using MainDb first = host.Context();
            await using MainDb second = host.Context();
            await using IDbContextTransaction one =
                await first.Database.BeginTransactionAsync();
            await using IDbContextTransaction two =
                await second.Database.BeginTransactionAsync();
            await PublishAsync(host, first, id, 1);

            update.Context = second;
            Task<string> other = ResultAsync(async () =>
                "version " + (await PublishAsync(host, second, id, 1)).Number
            );
            await update.Sent.WaitAsync(TimeSpan.FromMinutes(1));
            Assert.False(other.IsCompleted);
            await EndAsync(one, commit);

            Assert.Equal(
                commit ? WorkflowErrors.DraftChanged : "version 2",
                await other
            );
            second.Add(new Note { CompanyId = Company, Text = "second" });
            await second.SaveChangesAsync();
            await two.CommitAsync();
            Assert.Equal(["second"], await host.NotesAsync());
            await using MainDb read = host.Context();
            Assert.Equal("new 2", await StartedAsync(host, read));
            Assert.Equal(
                2,
                await read.Set<WorkflowVersionRecord>().CountAsync()
            );
        }
    }

    // Neither finds a workflow, and the first is over between the read and the insert of the second.
    [PostgresFact]
    public async Task Two_open_transactions_seed_one_workflow()
    {
        foreach (bool commit in new[] { true, false })
        {
            var gate = new SeedGate();
            await using HelpdeskHost<MainDb> host = await StartAsync(
                server: true,
                after: services =>
                    services.ConfigureDbContext<MainDb>(options =>
                        options.AddInterceptors(gate)
                    ),
                seed: false
            );
            await using MainDb first = host.Context();
            await using MainDb second = host.Context();
            await using IDbContextTransaction one =
                await first.Database.BeginTransactionAsync();
            await using IDbContextTransaction two =
                await second.Database.BeginTransactionAsync();
            second.Add(new Note { CompanyId = Company, Text = "second" });
            gate.Between = async () =>
            {
                Assert.True(await SeedAsync(host, first, Drawing("one")));
                await EndAsync(one, commit);
            };

            string result = await ResultAsync(async () =>
                "seeded " + await SeedAsync(host, second, Drawing("two"))
            );

            Assert.Equal(
                commit ? WorkflowErrors.Changed : "seeded True",
                result
            );
            // The transaction goes on, also on PostgreSQL after the refused insert.
            await second.SaveChangesAsync();
            await two.CommitAsync();
            Assert.Equal(["second"], await host.NotesAsync());
            await using MainDb read = host.Context();
            Assert.Equal(
                commit ? "one 1" : "two 1",
                await StartedAsync(host, read)
            );
        }
    }

    private static Task<HelpdeskHost<MainDb>> WithAsync(SentUpdate update) =>
        StartAsync(server: true, after: services =>
            services.ConfigureDbContext<MainDb>(options =>
                options.AddInterceptors(update)
            )
        );

    private static Task EndAsync(
        IDbContextTransaction transaction,
        bool commit
    ) => commit ? transaction.CommitAsync() : transaction.RollbackAsync();

    private static async Task<string> ResultAsync(Func<Task<string>> work)
    {
        try
        {
            return await work();
        }
        catch (WorkflowException exception)
        {
            return exception.Code;
        }
    }
}
