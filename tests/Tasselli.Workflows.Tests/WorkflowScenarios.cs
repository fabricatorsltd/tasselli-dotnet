using System.Linq.Expressions;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Scoping;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Tenancy.Rows;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;

namespace Tasselli.Workflows.Tests;

// What runs on SQLite and again on the test server.
internal static class WorkflowScenarios
{
    // The order is given by the steps: both read, both move, one saves first.
    public static async Task Two_moves_at_the_same_time(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync(change: ticket =>
        {
            ticket.Resolution = "Done";
            ticket.AssigneeId = WorkflowFixture.Anna;
            ticket.RequesterEmail = "rita@example.com";
        });

        await host.WorkAsync(async workflows =>
        {
            await using MainDb first = host.Context();
            await using MainDb second = host.Context();
            Ticket one = await ReadAsync(first, id);
            Ticket two = await ReadAsync(second, id);
            await workflows.MoveAsync(first, one, "close", Anna, null, default);
            await workflows.MoveAsync(
                second,
                two,
                "close",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(first, default);

            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(second, default))
            );

            // The mail of the lost move is still in the context, which must not send it.
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                second.SaveChangesAsync()
            );
            Assert.Throws<InvalidOperationException>(() =>
                second.SaveChanges()
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.SaveAsync(second, default)
            );
            await second.Entry(two).ReloadAsync();
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                second.SaveChangesAsync()
            );

            second.ChangeTracker.Clear();
            two = await ReadAsync(second, id);
            two.Subject = "Seen";
            await second.SaveChangesAsync();
        });

        Assert.Equal("closed", (await host.StoredAsync(id)).State);
        Assert.Equal(
            ["rita@example.com: Closed: Printer on fire"],
            await host.NotesAsync()
        );
    }

    public static async Task A_lost_race_through_SaveChanges(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync();

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "wait", Anna, null, default);
            await MoveAsync(host, id, "wait");

            await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
                db.SaveChangesAsync()
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });
    }

    // Where EF Core has no transaction of its own and no savepoint: the host catches the failure and commits.
    public static async Task A_lost_race_that_nothing_takes_back(
        string how,
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    // SQLite takes no part in such a transaction, and says so unless the host turns that off.
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options.ConfigureWarnings(warnings =>
                                warnings.Ignore(
                                    RelationalEventId.AmbientTransactionWarning
                                )
                            )
                        ),
                }
            );
        Guid id = await host.TicketAsync(change: Closable);
        var read = new TransactionOptions
        {
            IsolationLevel = IsolationLevel.ReadCommitted,
        };

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            using TransactionScope? scope =
                how == "scope"
                    ? new TransactionScope(
                        TransactionScopeOption.Required,
                        read,
                        TransactionScopeAsyncFlowOption.Enabled
                    )
                    : null;
            // Two connections in one scope need a distributed transaction, which only Windows has.
            if (scope is not null)
            {
                await db.Database.OpenConnectionAsync();
            }
            using CommittableTransaction? enlisted =
                how == "enlisted" ? new CommittableTransaction(read) : null;
            if (enlisted is not null)
            {
                await db.Database.OpenConnectionAsync();
                db.Database.EnlistTransaction(enlisted);
            }
            if (how == "never")
            {
                db.Database.AutoTransactionBehavior =
                    AutoTransactionBehavior.Never;
            }
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            using (
                var other = new TransactionScope(
                    TransactionScopeOption.Suppress,
                    TransactionScopeAsyncFlowOption.Enabled
                )
            )
            {
                await MoveAsync(host, id, "close");
                other.Complete();
            }

            Exception? error = await Record.ExceptionAsync(() =>
                workflows.SaveAsync(db, default)
            );
            Exception? plain = await Record.ExceptionAsync(() =>
                db.SaveChangesAsync()
            );
            scope?.Complete();
            enlisted?.Commit();

            Assert.Contains(
                "TransactionScope",
                Assert.IsType<InvalidOperationException>(error).Message
            );
            Assert.Equal(
                error!.Message,
                Assert.IsType<InvalidOperationException>(plain).Message
            );
        });

        Assert.Single(await host.NotesAsync());
    }

    public static async Task A_publication_between_the_read_and_the_save(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync();

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            WorkflowMove move = await workflows.MoveAsync(
                db,
                ticket,
                "wait",
                Anna,
                null,
                default
            );
            await host.PublishAsync(
                Definition(
                    """{ "key": "back", "from": ["waiting"], "to": "new", "label": { "en": "Back" }, "who": [{ "everyone": true }] }"""
                ),
                2
            );
            await workflows.SaveAsync(db, default);
            Assert.Equal(1, move.Version);

            // The next move follows the new version.
            move = await workflows.MoveAsync(
                db,
                ticket,
                "back",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
            Assert.Equal(2, move.Version);
        });

        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    // The backup had version 2, and another version 2 was published after it.
    public static async Task A_restored_database(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync();
        await host.PublishAsync(Definition(Go("", key: "lost")), 2);
        Assert.Contains("lost", await ButtonsAsync(host, id));

        await host.PublishAsync(Definition(Go("", key: "again")), 2);

        string[] buttons = await ButtonsAsync(host, id);
        Assert.Contains("again", buttons);
        Assert.DoesNotContain("lost", buttons);
    }

    public static async Task A_parent_and_a_subtask_in_one_save(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid parent = await host.TicketAsync(change: Closable);
        Guid child = await host.TicketAsync(change: ticket =>
        {
            Closable(ticket);
            ticket.ParentId = parent;
        });

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket subtask = await ReadAsync(db, child);
            Ticket whole = await ReadAsync(db, parent);
            Assert.Equal(
                WorkflowErrors.ConditionNotMet,
                await CodeAsync(() =>
                    workflows.MoveAsync(db, whole, "close", Anna, null, default)
                )
            );

            // The same context goes on after a refusal.
            await workflows.MoveAsync(
                db,
                subtask,
                "close",
                Anna,
                null,
                default
            );
            await workflows.MoveAsync(db, whole, "wait", Anna, null, default);
            await workflows.SaveAsync(db, default);
        });

        Assert.Equal("closed", (await host.StoredAsync(child)).State);
        Assert.Equal("waiting", (await host.StoredAsync(parent)).State);
        Assert.Equal(
            [child.ToString(), parent.ToString()],
            host.Effects.Moves.Select(move => move.EntityKey)
        );
    }

    public static async Task A_state_changed_directly(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync();
        await using MainDb db = host.Context();
        Ticket ticket = await ReadAsync(db, id);

        ticket.State = "closed";
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            db.SaveChangesAsync()
        );
        Assert.Throws<InvalidOperationException>(() => db.SaveChanges());
        ticket.State = "new";
        ticket.Subject = "Only this";
        await db.SaveChangesAsync();

        // A new entity too, with a state and without one.
        db.Add(new Ticket { CompanyId = Company, State = "closed" });
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            db.SaveChangesAsync()
        );
        db.ChangeTracker.Clear();
        db.Add(new Ticket { CompanyId = Company });
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            db.SaveChangesAsync()
        );

        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("new", "Only this"), (stored.State, stored.Subject));
    }

    // Someone else made the same move, and the entity is read again before the save.
    public static async Task A_reloaded_entity_does_not_end_the_move(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync(change: Closable);

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            await MoveAsync(host, id, "close");
            await db.Entry(ticket).ReloadAsync();

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.SaveAsync(db, default)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });

        Assert.Single(await host.NotesAsync());
    }

    public static async Task A_savepoint_takes_a_move_back(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync(change: Closable);

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            await transaction.CreateSavepointAsync("before");
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            await workflows.SaveAsync(db, default);
            await transaction.RollbackToSavepointAsync("before");

            // The entity in memory is closed and its row is not.
            await workflows.TriggerAsync(db, ticket, "answered", Job, default);
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(db, default))
            );
            db.ChangeTracker.Clear();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "wait",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
            await transaction.CommitAsync();
        });

        Assert.Equal("waiting", (await host.StoredAsync(id)).State);
        Assert.Empty(await host.NotesAsync());
    }

    public static async Task A_rollback_leaves_nothing(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Guid id = await host.TicketAsync(change: Closable);

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "close",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
            await transaction.RollbackAsync();
        });

        Assert.Equal("new", (await host.StoredAsync(id)).State);
        Assert.Empty(await host.NotesAsync());
    }

    // Both nodes found no workflow: the second is stopped right before its insert until the first is done.
    public static async Task A_seed_called_by_two_nodes_at_once(bool server)
    {
        var gate = new SeedGate();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    Seed = false,
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options.AddInterceptors(gate)
                        ),
                }
            );
        gate.Between = async () =>
            Assert.True(await host.SeedAsync(Definition()));

        Assert.False(await host.SeedAsync(Definition(start: "waiting")));

        // Nothing is published over it, and the definition is not even read.
        Assert.False(await host.SeedAsync("{}"));
        await using MainDb db = host.Context();
        WorkflowRecord row = await db.Set<WorkflowRecord>().SingleAsync();
        WorkflowVersionRecord version = await db.Set<WorkflowVersionRecord>()
            .SingleAsync();
        Assert.Equal(
            (row.Id, 1, 1),
            (version.WorkflowId, version.Number, row.Version)
        );
        Assert.Contains(
            "\"to\": \"new\"",
            version.Definition[..120],
            StringComparison.Ordinal
        );
    }

    public static async Task Scopes_and_variants_that_differ_only_in_case(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        Assert.True(
            await host.SeedAsync(
                Definition(start: "waiting"),
                scope: "company:ACME"
            )
        );
        Assert.True(await host.SeedAsync(Definition(), "bug"));
        Assert.True(await host.SeedAsync(Definition(start: "waiting"), "BUG"));

        Assert.Equal("new", await StartedAsync(host, Company, null));
        Assert.Equal("waiting", await StartedAsync(host, "ACME", null));
        Assert.Equal("new", await StartedAsync(host, Company, "bug"));
        Assert.Equal("waiting", await StartedAsync(host, Company, "BUG"));

        // The scope of each list is compared again after the read.
        foreach (
            (string scope, int count) in new[]
            {
                (Scope, 3),
                ("company:ACME", 1),
            }
        )
        {
            IReadOnlyList<WorkflowSummary> listed =
                await host.WithManagementAsync(management =>
                    management.ListAsync(scope, default)
                );
            Assert.Equal(count, listed.Count);
            await using MainDb read = host.Context();
            IReadOnlyList<WorkflowChoice> chosen = await host
                .Services.GetRequiredService<WorkflowVersions>()
                .ChooseAsync(read, scope, "ticket", _ => true, default);
            Assert.Equal(count, chosen.Count);
        }

        await host.WithManagementAsync(async management =>
        {
            await management.RemoveScopeAsync("company:ACME", default);
            return true;
        });

        Assert.Equal("new", await StartedAsync(host, Company, null));
        Assert.Equal(
            WorkflowErrors.NotConfigured,
            await CodeAsync(() => StartedAsync(host, "ACME", null))
        );
        await using MainDb db = host.Context();
        Assert.Equal(3, await db.Set<WorkflowVersionRecord>().CountAsync());
    }

    public static async Task The_limit_of_one_scope_leaves_the_others_alone(
        bool server
    )
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    Options = options => options.MaximumWorkflows = 1,
                }
            );
        Assert.Equal(
            WorkflowErrors.LimitReached,
            await CodeAsync(() => host.SeedAsync(Definition(), "bug"))
        );
        Assert.True(await host.SeedAsync(Definition(), scope: "company:ACME"));
    }

    public static async Task Entities_by_the_meaning_of_their_state(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        await host.SeedAsync(
            Definition(
                    """{ "key": "x", "from": ["new"], "to": "closed", "label": { "en": "X" }, "who": [{ "everyone": true }] }"""
                )
                .Replace(
                    "\"category\": \"in-progress\"",
                    "\"category\": \"done\"",
                    StringComparison.Ordinal
                ),
            "bug"
        );
        foreach (string? type in new[] { null, "", "bug", "other" })
        {
            foreach (string state in new[] { "new", "waiting", "closed" })
            {
                await host.TicketAsync(state, ticket =>
                {
                    ticket.TypeKey = type;
                    ticket.Subject = (type ?? "null") + " " + state;
                });
            }
        }

        async Task<string[]> FindAsync(Func<WorkflowState, bool> states)
        {
            string[] found = [];
            await host.WorkAsync(async workflows =>
            {
                await using MainDb db = host.Context();
                Expression<Func<Ticket, bool>> filter =
                    await workflows.WhereAsync<Ticket>(
                        db,
                        Scope,
                        states,
                        default
                    );
                found = await db.Set<Ticket>()
                    .Where(ticket => ticket.CompanyId == Company)
                    .Where(filter)
                    .Select(ticket => ticket.Subject)
                    .ToArrayAsync();
            });
            return [.. found.Order(StringComparer.Ordinal)];
        }

        Assert.Equal(
            [
                " new",
                " waiting",
                "bug new",
                "null new",
                "null waiting",
                "other new",
                "other waiting",
            ],
            await FindAsync(state => state.Category != WorkflowCategory.Done)
        );
        Assert.Equal(
            [" closed", "bug closed", "null closed", "other closed"],
            await FindAsync(state => state.Marks.Contains("won"))
        );
        Assert.Empty(await FindAsync(_ => false));
    }

    // One database holds the rows of every tenant.
    public static async Task Rows_of_a_tenant_in_one_database(bool server)
    {
        await using HelpdeskHost<RowsDb> host =
            await HelpdeskHost<RowsDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    Seed = false,
                    After = services =>
                        services.AddTasselliTenantRows<RowsDb>(),
                }
            );
        ITenantScope tenants = host.Services.GetRequiredService<ITenantScope>();
        await host.SeedAsync(Definition());
        await host.SeedAsync(
            Definition(start: "waiting"),
            scope: "company:other"
        );
        var ids = new Dictionary<string, Guid>();
        foreach (string tenant in new[] { Company, "other" })
        {
            await tenants.RunAsync(
                tenant,
                async _ =>
                    await host.WorkAsync(async workflows =>
                    {
                        await using RowsDb db = host.Context();
                        var ticket = new Ticket { CompanyId = tenant };
                        db.Add(ticket);
                        WorkflowMove move = await workflows.StartAsync(
                            db,
                            ticket,
                            Anna,
                            default
                        );
                        await workflows.SaveAsync(db, default);
                        ids.Add(move.To, ticket.Id);
                    }),
                default
            );
        }
        Assert.Equal(["new", "waiting"], ids.Keys);

        await tenants.RunAsync(
            "other",
            async _ =>
                await host.WorkAsync(async workflows =>
                {
                    await using RowsDb db = host.Context();
                    Ticket ticket = await db.Set<Ticket>().SingleAsync();
                    ticket.Resolution = "Done";
                    ticket.AssigneeId = WorkflowFixture.Bruno;
                    await db.SaveChangesAsync();
                    await workflows.MoveAsync(
                        db,
                        ticket,
                        "close",
                        Bruno,
                        null,
                        default
                    );
                    await workflows.SaveAsync(db, default);
                }),
            default
        );

        Assert.Equal("closed", (await host.StoredAsync(ids["waiting"])).State);
        Assert.Equal("new", (await host.StoredAsync(ids["new"])).State);
        Assert.Single(await host.NotesAsync());
    }

    // The entry of a record with a generated key is saved by a second save, inside the first one.
    public static async Task The_audit_trail_saves_again_inside_a_save(
        bool server,
        bool auditFirst
    )
    {
        static void Audit(IServiceCollection services) =>
            services.AddTasselliAuditTrail<MainDb>();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Server = server,
                    Seed = false,
                    Before = auditFirst ? Audit : null,
                    After = auditFirst ? null : Audit,
                }
            );
        IAuditScope audits = host.Services.GetRequiredService<IAuditScope>();
        using (audits.RunAs(new AuditActor("anna", AuditActorKind.User)))
        {
            Assert.True(await host.SeedAsync(Definition()));
        }
        Guid id = await host.TicketAsync(change: Closable);

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            using IDisposable actor = audits.RunAs(
                new AuditActor("anna", AuditActorKind.User)
            );
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            Ticket ticket = await ReadAsync(db, id);
            db.Add(new Invoice { Number = "1" });
            await workflows.MoveAsync(db, ticket, "close", Anna, null, default);
            await workflows.SaveAsync(db, default);
            ticket.Subject = "Later";
            await db.SaveChangesAsync();
            await transaction.CommitAsync();
            Assert.DoesNotContain(db.ChangeTracker.Entries(), entry =>
                entry.Entity is WorkflowVersionRecord
            );
        });

        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("closed", "Later"), (stored.State, stored.Subject));
        Assert.Single(await host.NotesAsync());
    }

    public static async Task A_generated_key(bool server)
    {
        await using HelpdeskHost<MainDb> host = await StartAsync(server);
        string plain = """
            { "languages": ["en"], "start": { "to": "new" THEN },
              "states": [{ "key": "new", "label": { "en": "New" }, "category": "to-do" }], "transitions": [] }
            """;
        WorkflowException refused = await Assert.ThrowsAsync<WorkflowException>(
            () =>
                host.SeedAsync(
                    plain.Replace(
                        "THEN",
                        """, "then": [{ "action": "x" }]""",
                        StringComparison.Ordinal
                    ),
                    kind: "order"
                )
        );
        Assert.Contains(refused.Problems, problem =>
            problem.Path == "$.start.then"
        );
        Assert.True(
            await host.SeedAsync(
                plain.Replace("THEN", "", StringComparison.Ordinal),
                kind: "order"
            )
        );

        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            var order = new Order();
            db.Add(order);
            WorkflowMove move = await workflows.StartAsync(
                db,
                order,
                Anna,
                default
            );
            await workflows.SaveAsync(db, default);
            Assert.Equal(("", "new"), (move.EntityKey, order.State));
            Assert.True(order.Id > 0);
        });
    }

    public static Task<HelpdeskHost<MainDb>> StartAsync(bool server = false) =>
        HelpdeskHost<MainDb>.CreateAsync(new HelpdeskSetup { Server = server });

    public static Task<Ticket> ReadAsync(DbContext db, Guid id) =>
        db.Set<Ticket>().SingleAsync(ticket => ticket.Id == id);

    public static void Closable(Ticket ticket)
    {
        ticket.Resolution = "Done";
        ticket.AssigneeId = WorkflowFixture.Anna;
    }

    public static async Task<string> CodeAsync(Func<Task> work) =>
        (await Assert.ThrowsAsync<WorkflowException>(work)).Code;

    public static Task<WorkflowMove> MoveAsync(
        HelpdeskHost<MainDb> host,
        Guid id,
        string transition,
        Action<Ticket>? change = null
    ) => MoveAsync(host, id, transition, Anna, change);

    public static async Task<WorkflowMove> MoveAsync(
        HelpdeskHost<MainDb> host,
        Guid id,
        string transition,
        Kernel.Security.Authorization.PermissionActor actor,
        Action<Ticket>? change = null,
        string? locale = null
    )
    {
        WorkflowMove? move = null;
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            change?.Invoke(ticket);
            move = await workflows.MoveAsync(
                db,
                ticket,
                transition,
                actor,
                locale,
                default
            );
            await workflows.SaveAsync(db, default);
        });
        return move!;
    }

    public static async Task<string[]> ButtonsAsync(
        HelpdeskHost<MainDb> host,
        Guid id
    )
    {
        string[] keys = [];
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            WorkflowView view = await workflows.ViewAsync(
                db,
                await ReadAsync(db, id),
                Anna,
                null,
                default
            );
            keys = [.. view.Transitions.Select(button => button.Key)];
        });
        return keys;
    }

    private static async Task<string> StartedAsync(
        HelpdeskHost<MainDb> host,
        string company,
        string? type
    )
    {
        string state = "";
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            var ticket = new Ticket { CompanyId = company, TypeKey = type };
            db.Add(ticket);
            state = (await workflows.StartAsync(db, ticket, Anna, default)).To;
        });
        return state;
    }
}
