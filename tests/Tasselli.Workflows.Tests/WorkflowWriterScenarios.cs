using System.Data.Common;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Integrations.Tests;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowManagementScenarios;

namespace Tasselli.Workflows.Tests;

// Publications in the transaction of the caller, on SQLite and again on the test server.
internal static class WorkflowWriterScenarios
{
    // The version is used inside the transaction, so it was read and kept, and then it never was.
    public static async Task A_rollback_leaves_no_version_anywhere(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("gone", "new", "closed"));
        await using MainDb db = host.Context();
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            WorkflowVersion version = await PublishAsync(host, db, id, 1);

            Assert.Equal(2, version.Number);
            Assert.Equal("gone 2", await StartedAsync(host, db));
            Assert.Equal("gone,new,closed", await StatesAsync(host, db));
            await using (MainDb other = host.Context())
            {
                Assert.Equal("new 1", await StartedAsync(host, other));
                Assert.Equal("new,closed", await StatesAsync(host, other));
            }
            Assert.Equal("gone 2", await StartedAsync(host, db));
            await transaction.RollbackAsync();
        }

        db.ChangeTracker.Clear();
        Assert.Equal("new 1", await StartedAsync(host, db));
        Assert.Equal("new,closed", await StatesAsync(host, db));
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(
            (1, 1),
            (detail.Summary.Revision, detail.Summary.Version!.Number)
        );

        // Another version takes the same number.
        await SaveAsync(host, id, 1, Drawing("real", "new", "closed"));
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            Assert.Equal(2, (await PublishAsync(host, db, id, 2)).Number);
            await transaction.CommitAsync();
        }
        await using MainDb last = host.Context();
        Assert.Equal("real 2", await StartedAsync(host, last));
        Assert.Equal("real,new,closed", await StatesAsync(host, last));
    }

    // A company and its workflow, with a change that nobody saved yet.
    public static async Task A_seed_commits_with_the_rows_of_the_caller(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            seed: false
        );
        foreach (bool commit in new[] { false, true })
        {
            await using MainDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            var note = new Note { CompanyId = Company, Text = "created" };
            db.Add(note);

            Assert.True(await SeedAsync(host, db, Drawing("new")));

            // Saved, and still the entity of the caller.
            Assert.Equal(EntityState.Unchanged, db.Entry(note).State);
            note.Text = "changed";
            await db.SaveChangesAsync();
            Assert.Equal("new 1", await StartedAsync(host, db));
            if (commit)
            {
                await transaction.CommitAsync();
            }
            else
            {
                await transaction.RollbackAsync();
            }

            Assert.Equal(commit ? ["changed"] : [], await host.NotesAsync());
            Assert.Equal(commit ? 1 : 0, (await ListAsync(host, Scope)).Count);
        }

        // Published already: nothing is written, and the change waits for the caller.
        await using MainDb again = host.Context();
        await using IDbContextTransaction last =
            await again.Database.BeginTransactionAsync();
        var waiting = new Note { CompanyId = Company, Text = "waiting" };
        again.Add(waiting);
        Assert.False(await SeedAsync(host, again, Drawing("other")));
        Assert.Equal(EntityState.Added, again.Entry(waiting).State);
        await again.SaveChangesAsync();
        await last.CommitAsync();
        Assert.Equal(["changed", "waiting"], await host.NotesAsync());
    }

    public static async Task A_seed_keeps_the_draft_of_a_variant(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        await using MainDb db = host.Context();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();

        Assert.True(
            await SeedAsync(host, db, Drawing("mine", "new", "closed"), "bug")
        );
        Assert.True(
            await SeedAsync(host, db, Drawing("task", "new", "closed"), "task")
        );
        await transaction.CommitAsync();

        Assert.Equal("mine 1", await StartedAsync(host, db, "bug"));
        Assert.Equal("task 1", await StartedAsync(host, db, "task"));
        WorkflowDetail detail = await GetAsync(host, id);
        Assert.Equal(
            (1, true),
            (detail.Summary.Revision, detail.Draft is not null)
        );
    }

    // Another publication between the check and the write. The transaction commits all the same, as after a catch.
    public static async Task A_lost_publication_leaves_the_rest(bool server)
    {
        var gate = new GateRoles();
        await using HelpdeskHost<MainDb> host = await StartAsync(server, gate);
        Guid shared = await OnlyAsync(host);
        await SaveAsync(host, shared, 0, Drawing("new", "closed", "extra"));
        Guid id = (await CreateAsync(host, "bug")).Summary.Id;
        await using MainDb db = host.Context();
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            // The first version of the variant was compared with a version that is no longer in force.
            gate.Between = async () => await PublishAsync(host, db, shared, 1);
            var note = new Note { CompanyId = Company, Text = "kept" };
            db.Add(note);

            Assert.Equal(
                WorkflowErrors.DraftChanged,
                await CodeAsync(() => PublishAsync(host, db, id, 1))
            );
            gate.Between = async () => await SaveInAsync(db, id);
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() =>
                    SeedAsync(
                        host,
                        db,
                        Drawing("new", "closed", "extra"),
                        "bug"
                    )
                )
            );

            Assert.Equal(EntityState.Unchanged, db.Entry(note).State);
            Assert.DoesNotContain(db.ChangeTracker.Entries(), entry =>
                entry.State == EntityState.Added
            );
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }

        Assert.Equal(["kept"], await host.NotesAsync());
        Assert.Equal("new 2", await StartedAsync(host, db));
        Assert.Null((await GetAsync(host, id)).Summary.Version);
        await using MainDb read = host.Context();
        Assert.Equal(2, await read.Set<WorkflowVersionRecord>().CountAsync());
    }

    // The audit entry needs an actor, and by then the row of the workflow was changed. The caller commits.
    public static async Task A_failure_takes_the_whole_publication_back(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services => services.AddTasselliAuditTrail<MainDb>(),
            seed: false
        );
        IAuditScope audits = host.Services.GetRequiredService<IAuditScope>();
        IDisposable Anna() =>
            audits.RunAs(new AuditActor("anna", AuditActorKind.User));
        using (Anna())
        {
            await host.SeedAsync(Drawing("new"));
        }
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new", "more"));
        await using MainDb db = host.Context();
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            db.Add(new Note { CompanyId = Company, Text = "kept" });
            await Assert.ThrowsAsync<AuditException>(() =>
                PublishAsync(host, db, id, 1)
            );
            await Assert.ThrowsAsync<AuditException>(() =>
                SeedAsync(host, db, Drawing("new"), "bug")
            );
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }
        Assert.Equal(["kept"], await host.NotesAsync());
        Assert.Equal("new 1", await StartedAsync(host, db));
        Assert.True((await GetAsync(host, id)).Summary.HasDraft);
        Assert.Single(await ListAsync(host, Scope));

        // With an actor, the entry goes where the version goes.
        foreach (bool commit in new[] { false, true })
        {
            await using MainDb context = host.Context();
            await using IDbContextTransaction transaction =
                await context.Database.BeginTransactionAsync();
            using (Anna())
            {
                await PublishAsync(host, context, id, 1);
            }
            Assert.Equal(1, await EntriesAsync(context));
            if (commit)
            {
                await transaction.CommitAsync();
            }
            else
            {
                await transaction.RollbackAsync();
            }
            Assert.Equal(commit ? 1 : 0, await EntriesAsync(context));
        }
    }

    // The save of the version fails, after its row and its audit entry were added to the context.
    public static async Task A_failed_save_leaves_nothing_to_save(bool server)
    {
        var step = new FailingVersion();
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            after: services =>
                services
                    .AddTasselliAuditTrail<MainDb>()
                    .ConfigureDbContext<MainDb>(options =>
                        options.AddInterceptors(step)
                    ),
            seed: false
        );
        using IDisposable actor = host
            .Services.GetRequiredService<IAuditScope>()
            .RunAs(new AuditActor("anna", AuditActorKind.User));
        await host.SeedAsync(Drawing("new"));
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new", "more"));
        await using MainDb db = host.Context();
        await using (
            IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync()
        )
        {
            step.Fails = true;
            await Assert.ThrowsAsync<TimeoutException>(() =>
                PublishAsync(host, db, id, 1)
            );
            await Assert.ThrowsAsync<TimeoutException>(() =>
                SeedAsync(host, db, Drawing("new"), "bug")
            );
            step.Fails = false;
            db.Add(new Note { CompanyId = Company, Text = "after" });
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
        }

        Assert.Equal(["after"], await host.NotesAsync());
        Assert.Equal(0, await EntriesAsync(db));
        Assert.Equal(1, await db.Set<WorkflowVersionRecord>().CountAsync());
        Assert.Equal(1, await db.Set<AuditEntryRecord>().CountAsync());
        // The same context and draft go on.
        await using IDbContextTransaction next =
            await db.Database.BeginTransactionAsync();
        Assert.Equal(2, (await PublishAsync(host, db, id, 1)).Number);
        await next.CommitAsync();
        Assert.Equal("new 2", await StartedAsync(host, db));
    }

    public static async Task A_savepoint_takes_a_publication_back(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("gone", "new", "closed"));
        await using MainDb db = host.Context();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        await transaction.CreateSavepointAsync("before");
        await PublishAsync(host, db, id, 1);
        Assert.Equal("gone 2", await StartedAsync(host, db));

        await transaction.RollbackToSavepointAsync("before");

        Assert.Equal("new 1", await StartedAsync(host, db));
        Assert.Equal(2, (await PublishAsync(host, db, id, 1)).Number);
        await transaction.CommitAsync();
        Assert.Equal("gone 2", await StartedAsync(host, db));
    }

    // Where there is no transaction to join, or none that can go back a step.
    // Its name is free again, so the way back to it finds nothing. SQL Server keeps every savepoint to the end.
    public static async Task A_publication_leaves_no_savepoint(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("new", "closed", "extra"));
        await using MainDb db = host.Context();
        foreach (string call in new[] { "publish", "seed" })
        {
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            _ =
                call == "publish"
                    ? (await PublishAsync(host, db, id, 1)).Number == 2
                    : await SeedAsync(
                        host,
                        db,
                        Drawing("task", "new", "closed"),
                        "task"
                    );

            Task BackAsync() =>
                transaction.RollbackToSavepointAsync("tasselli_workflow");
            if (server && TestServer.UsesSqlServer)
            {
                await BackAsync();
            }
            else
            {
                await Assert.ThrowsAnyAsync<DbException>(BackAsync);
            }
            await transaction.RollbackAsync();
            db.ChangeTracker.Clear();
        }
    }

    public static async Task Where_nothing_is_published(string how, bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(
            server,
            // SQLite takes no part in such a transaction, and says so unless the host turns that off.
            after: services =>
                services.ConfigureDbContext<MainDb>(options =>
                {
                    options.ConfigureWarnings(warnings =>
                        warnings.Ignore(
                            RelationalEventId.AmbientTransactionWarning
                        )
                    );
                    if (how == "no savepoints")
                    {
                        options.ReplaceService<
                            IRelationalTransactionFactory,
                            WorkflowSaveTests.NoSavepoints
                        >();
                    }
                })
        );
        Guid id = await OnlyAsync(host);
        await SaveAsync(host, id, 0, Drawing("gone", "new", "closed"));
        var read = new TransactionOptions
        {
            IsolationLevel = IsolationLevel.ReadCommitted,
        };
        await using (MainDb db = host.Context())
        {
            using TransactionScope? scope =
                how == "scope"
                    ? new TransactionScope(
                        TransactionScopeOption.Required,
                        read,
                        TransactionScopeAsyncFlowOption.Enabled
                    )
                    : null;
            using CommittableTransaction? enlisted =
                how == "enlisted" ? new CommittableTransaction(read) : null;
            await db.Database.OpenConnectionAsync();
            if (enlisted is not null)
            {
                db.Database.EnlistTransaction(enlisted);
            }
            await using IDbContextTransaction? transaction =
                how == "no savepoints"
                    ? await db.Database.BeginTransactionAsync()
                    : null;
            db.Add(new Note { CompanyId = Company, Text = "waiting" });
            host.Commands.Clear();

            foreach (
                Func<Task> call in new Func<Task>[]
                {
                    async () => await PublishAsync(host, db, id, 1),
                    async () =>
                        await SeedAsync(host, db, Drawing("new"), "bug"),
                }
            )
            {
                Assert.Contains(
                    "Database.BeginTransaction",
                    (
                        await Assert.ThrowsAsync<InvalidOperationException>(
                            call
                        )
                    ).Message
                );
            }

            Assert.Empty(host.Commands);
            Assert.Equal(
                EntityState.Added,
                Assert.Single(db.ChangeTracker.Entries<Note>()).State
            );
        }

        await using MainDb after = host.Context();
        Assert.Equal("new 1", await StartedAsync(host, after));
        Assert.Empty(await host.NotesAsync());
    }

    public static Task<WorkflowVersion> PublishAsync(
        HelpdeskHost<MainDb> host,
        MainDb db,
        Guid id,
        int revision,
        string scope = Scope
    ) =>
        WithWriterAsync(host, writer =>
            writer.PublishAsync(db, scope, id, revision, default)
        );

    public static Task<bool> SeedAsync(
        HelpdeskHost<MainDb> host,
        MainDb db,
        string definition,
        string? variant = null,
        string scope = Scope,
        string kind = "ticket"
    ) =>
        WithWriterAsync(host, writer =>
            writer.SeedAsync(
                db,
                scope,
                kind,
                variant,
                Json(definition),
                default
            )
        );

    // The first state of a new ticket and the version that decided, for this context.
    public static async Task<string> StartedAsync(
        HelpdeskHost<MainDb> host,
        MainDb db,
        string? type = null
    )
    {
        string started = "";
        await host.WorkAsync(async workflows =>
        {
            var ticket = new Ticket { CompanyId = Company, TypeKey = type };
            db.Add(ticket);
            WorkflowMove move = await workflows.StartAsync(
                db,
                ticket,
                Anna,
                default
            );
            started = move.To + " " + move.Version;
            // It only asks: the ticket is not saved.
            db.ChangeTracker.Clear();
        });
        return started;
    }

    public static Task<string> CodeAsync(Func<Task> work) =>
        WorkflowScenarios.CodeAsync(work);

    private static async Task<string> StatesAsync(
        HelpdeskHost<MainDb> host,
        MainDb db
    )
    {
        var seen = new List<string>();
        await host.WorkAsync(workflows =>
            workflows.WhereAsync<Ticket>(
                db,
                Scope,
                state =>
                {
                    seen.Add(state.Key);
                    return true;
                },
                default
            )
        );
        return string.Join(',', seen);
    }

    private static async Task<T> WithWriterAsync<T>(
        HelpdeskHost<MainDb> host,
        Func<IWorkflowWriter, Task<T>> work
    )
    {
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        return await work(
            scope.ServiceProvider.GetRequiredService<IWorkflowWriter>()
        );
    }

    // Another draft of the workflow, in the same transaction.
    private static Task<int> SaveInAsync(MainDb db, Guid id) =>
        db.Set<WorkflowRecord>()
            .Where(row => row.Id == id)
            .ExecuteUpdateAsync(set =>
                set.SetProperty(row => row.Revision, row => row.Revision + 1)
            );

    private static Task<int> EntriesAsync(MainDb db) =>
        db.Set<AuditEntryRecord>()
            .CountAsync(entry => entry.ReasonCode == "workflows.published");

    // Fails the save of a version once everything was added to it.
    private sealed class FailingVersion : SaveChangesInterceptor
    {
        public bool Fails { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) =>
            Fails
            && eventData
                .Context!.ChangeTracker.Entries<WorkflowVersionRecord>()
                .Any()
                ? throw new TimeoutException()
                : ValueTask.FromResult(result);
    }
}
