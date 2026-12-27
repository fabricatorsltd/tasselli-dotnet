using System.Globalization;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Integrations.Tests;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

public sealed class WorkflowMoveTests
{
    // A retired state, and one that is not there.
    private static readonly string[] NotEntered = ["old", "nothing"];

    private const string Assignee = """{ "person": "assignee" }""";

    [Fact]
    public async Task A_new_entity_starts_and_moves_through_its_workflow()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        host.Roles.Held.Add((Anna.Subject, Close));
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            var ticket = new Ticket { CompanyId = Company };
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.StartAsync(db, ticket, Anna, default)
            );
            db.Add(ticket);
            WorkflowMove start = await workflows.StartAsync(
                db,
                ticket,
                Anna,
                default
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.MoveAsync(db, ticket, "wait", Anna, null, default)
            );
            await workflows.SaveAsync(db, default);
            Assert.Equal(
                new WorkflowMove(
                    start.Id,
                    "ticket",
                    ticket.Id.ToString(),
                    Scope,
                    1,
                    null,
                    null,
                    "new",
                    Anna,
                    host.Clock.Now,
                    "start"
                ),
                start
            );
            Assert.Equal(host.Clock.Now, ticket.StateSince);

            WorkflowView view = await workflows.ViewAsync(
                db,
                ticket,
                Anna,
                "it-CH",
                default
            );
            Assert.Equal("Nuovo", view.State.Label);
            Assert.Equal(
                [
                    ("wait", "Wait", true, null),
                    ("close", "Chiudi", false, "Scrivi prima una soluzione."),
                ],
                view.Transitions.Select(button =>
                    (button.Key, button.Label, button.Allowed, button.Message)
                )
            );

            host.Clock.Advance(TimeSpan.FromHours(1));
            ticket.Resolution = "Water";
            WorkflowMove close = await workflows.MoveAsync(
                db,
                ticket,
                "close",
                Anna,
                null,
                default
            );
            Assert.Equal(
                ("new", "closed", "permission:" + Close),
                (close.From, close.To, close.Authority)
            );
            await workflows.SaveAsync(db, default);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.StartAsync(db, ticket, Anna, default)
            );
            // The entity is the resource of the permission.
            Assert.All(host.Roles.Asked, resource =>
                Assert.Equal(
                    ("ticket", ticket.Id.ToString(), Scope),
                    (resource!.Kind, resource.Id, resource.Scope)
                )
            );
            Assert.Equal(host.Clock.Now, ticket.StateSince);
            Assert.Equal(2, host.Effects.Moves.Count);
        });
    }

    [Fact]
    public async Task The_same_answer_for_a_forbidden_and_an_unknown_transition()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync("closed");

        foreach (string transition in new[] { "close", "nothing" })
        {
            Assert.Equal(
                WorkflowErrors.NotAllowed,
                await CodeAsync(() => MoveAsync(host, id, transition))
            );
        }
        Assert.Equal(
            WorkflowErrors.OtherState,
            await CodeAsync(() => MoveAsync(host, id, "wait"))
        );
    }

    [Fact]
    public async Task Rules_on_the_actor_read_the_values_that_were_loaded()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.PublishAsync(
            Definition(
                Go("", Assignee, key: "mine")
                    + ","
                    + Go("", """{ "person": "team" }""", key: "ours")
                    + ","
                    + Go(
                        "",
                        when: """ "when": { "all": [{ "field": "assignee", "is": "not-actor" }] }, """,
                        key: "others"
                    )
            ),
            2
        );
        var team = Guid.NewGuid();
        await using (MainDb db = host.Context())
        {
            db.Add(
                new TeamMember { TeamId = team, UserId = WorkflowFixture.Anna }
            );
            await db.SaveChangesAsync();
        }
        Guid bruno = await host.TicketAsync(change: ticket =>
            ticket.AssigneeId = WorkflowFixture.Bruno
        );
        Guid anna = await host.TicketAsync(change: ticket =>
        {
            ticket.AssigneeId = WorkflowFixture.Anna;
            ticket.TeamId = team;
        });

        // The request makes its sender the assignee, puts the ticket in the sender's team, or names someone else.
        Assert.Equal(
            WorkflowErrors.NotAllowed,
            await CodeAsync(() =>
                MoveAsync(host, bruno, "mine", ticket =>
                    ticket.AssigneeId = WorkflowFixture.Anna
                )
            )
        );
        Assert.Equal(
            WorkflowErrors.NotAllowed,
            await CodeAsync(() =>
                MoveAsync(host, bruno, "ours", ticket => ticket.TeamId = team)
            )
        );
        Assert.Equal(
            WorkflowErrors.ConditionNotMet,
            await CodeAsync(() =>
                MoveAsync(host, anna, "others", ticket =>
                    ticket.AssigneeId = WorkflowFixture.Bruno
                )
            )
        );

        // Who was loaded still may, also while the request changes it.
        await MoveAsync(host, bruno, "others");
        WorkflowMove move = await MoveAsync(host, anna, "ours", ticket =>
            ticket.TeamId = null
        );
        Assert.Equal("person:team", move.Authority);
    }

    [Fact]
    public async Task A_move_starts_from_the_state_that_was_loaded()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            // A request that writes the state gets neither its buttons nor its transitions.
            ticket.State = "old";
            WorkflowView view = await workflows.ViewAsync(
                db,
                ticket,
                Anna,
                null,
                default
            );
            Assert.Equal("new", view.State.Key);
            Assert.Equal(
                WorkflowErrors.OtherState,
                await CodeAsync(() =>
                    workflows.MoveAsync(
                        db,
                        ticket,
                        "leave",
                        Anna,
                        null,
                        default
                    )
                )
            );
            WorkflowMove move = await workflows.MoveAsync(
                db,
                ticket,
                "wait",
                Anna,
                null,
                default
            );
            Assert.Equal("new", move.From);
            await workflows.SaveAsync(db, default);
        });
        Assert.Equal("waiting", (await host.StoredAsync(id)).State);
    }

    [Fact]
    public async Task The_variant_that_was_loaded_chooses_the_workflow()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.SeedAsync(
            Definition(
                    Go("")
                        + """, { "key": "auto", "from": ["new"], "to": "waiting", "label": { "en": "Auto" }, "trigger": "answered" }"""
                )
                .Replace(
                    "\"states\": [",
                    """
                    "states": [{ "key": "triage", "label": { "en": "Triage" }, "category": "to-do" },
                    """,
                    StringComparison.Ordinal
                ),
            "bug"
        );
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            // The request names the variant with the rules it likes.
            ticket.TypeKey = "bug";
            WorkflowView view = await workflows.ViewAsync(
                db,
                ticket,
                Anna,
                null,
                default
            );
            Assert.DoesNotContain(view.Transitions, button =>
                button.Key == "go"
            );
            Assert.Equal(
                WorkflowErrors.NotAllowed,
                await CodeAsync(() =>
                    workflows.MoveAsync(db, ticket, "go", Anna, null, default)
                )
            );
            Assert.Null(
                await workflows.TriggerAsync(
                    db,
                    ticket,
                    "answered",
                    Job,
                    default
                )
            );

            // The host that changes the variant places the entity in the same save.
            await workflows.PlaceAsync(db, ticket, "triage", Job, default);
            await workflows.SaveAsync(db, default);
        });
        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("triage", "bug"), (stored.State, stored.TypeKey));
    }

    [Fact]
    public async Task The_values_of_columns_meet_conditions_and_texts()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Ticket = ticket =>
                        ticket.Field(
                            "impact",
                            t => t.Impact,
                            field =>
                                field.Options([
                                    new("1", "One team"),
                                    new("2", "Everyone"),
                                ])
                        ),
                }
            );
        await host.PublishAsync(
            Definition(
                Go(
                    Mail("{priority} {impact}"),
                    when: """ "when": { "all": [{ "field": "priority", "is": "one-of", "value": ["High"] }, { "field": "impact", "is": "one-of", "value": ["2"] }] }, """
                )
            ),
            2
        );
        Guid low = await host.TicketAsync(change: ticket => ticket.Impact = 2);
        Guid high = await host.TicketAsync(change: ticket =>
        {
            ticket.Impact = 2;
            ticket.Priority = TicketPriority.High;
        });

        Assert.Equal(
            WorkflowErrors.ConditionNotMet,
            await CodeAsync(() => MoveAsync(host, low, "go"))
        );
        await MoveAsync(host, high, "go");

        Assert.Equal(["nobody: High Everyone"], await host.NotesAsync());
    }

    [Fact]
    public async Task A_filter_finds_a_null_variant_in_a_host_with_relational_nulls()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options.UseSqlite(sqlite =>
                                sqlite.UseRelationalNulls()
                            )
                        ),
                }
            );
        await host.SeedAsync(Definition(), "bug");
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Assert.Equal(
                id,
                (
                    await db.Set<Ticket>()
                        .Where(
                            await workflows.WhereAsync<Ticket>(
                                db,
                                Scope,
                                state => state.Key == "new",
                                default
                            )
                        )
                        .SingleAsync()
                ).Id
            );
        });
    }

    [Fact]
    public async Task An_effect_sees_what_the_action_before_it_changed()
    {
        string tell =
            """{ "notify": { "to": [{ "person": "assignee" }], "title": { "en": "{subject}" }, "text": { "en": "x" } } }""";
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.PublishAsync(
            Definition(Go(tell + """, { "action": "take" }, """ + tell)),
            2
        );
        Guid id = await host.TicketAsync();

        await MoveAsync(host, id, "go");

        Assert.Equal(
            ["nobody: Printer on fire", "2: Taken"],
            await host.NotesAsync()
        );
    }

    [Fact]
    public async Task One_entity_does_not_move_twice_before_a_save()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "wait", Anna, null, default);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.TriggerAsync(db, ticket, "answered", Job, default)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.PlaceAsync(db, ticket, "new", Job, default)
            );

            // The refusal is no failure of the first move.
            await workflows.SaveAsync(db, default);
            await workflows.TriggerAsync(db, ticket, "answered", Job, default);
            await workflows.SaveAsync(db, default);
        });
        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    [Fact]
    public async Task A_failure_after_the_state_was_set_blocks_the_context()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup { Pooled = true }
            );
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using (MainDb db = host.Context())
            {
                Ticket ticket = await ReadAsync(db, id);
                host.Effects.Failure = new TimeoutException();
                await Assert.ThrowsAsync<TimeoutException>(() =>
                    workflows.MoveAsync(
                        db,
                        ticket,
                        "close",
                        Anna,
                        null,
                        default
                    )
                );
                host.Effects.Failure = null;

                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    db.SaveChangesAsync()
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    workflows.ViewAsync(db, ticket, Anna, null, default)
                );
                // Without the entity its mail is still there.
                db.Entry(ticket).State = EntityState.Detached;
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    db.SaveChangesAsync()
                );
            }

            // The pool gives the same instance again.
            await using (MainDb db = host.Context())
            {
                Ticket ticket = await ReadAsync(db, id);
                ticket.Subject = "From the pool";
                await db.SaveChangesAsync();

                host.Effects.Failure = new OperationCanceledException();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                    workflows.MoveAsync(
                        db,
                        ticket,
                        "close",
                        Anna,
                        null,
                        default
                    )
                );
                host.Effects.Failure = null;
                db.ChangeTracker.Clear();
                await workflows.MoveAsync(
                    db,
                    await ReadAsync(db, id),
                    "close",
                    Anna,
                    null,
                    default
                );
                await workflows.SaveAsync(db, default);
            }
        });
        Assert.Equal(
            ["nobody: Closed: From the pool"],
            await host.NotesAsync()
        );
    }

    [Fact]
    public async Task A_move_that_is_not_saved_can_be_cleared()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync(change: Closable);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "close",
                Anna,
                null,
                default
            );
            db.ChangeTracker.Clear();
            (await ReadAsync(db, id)).Subject = "Other";
            await db.SaveChangesAsync();
        });
        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("new", "Other"), (stored.State, stored.Subject));
        Assert.Empty(await host.NotesAsync());
    }

    [Fact]
    public async Task What_a_move_added_is_not_saved_without_the_move()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync(change: Closable);
        Action<MainDb, Ticket>[] undo =
        [
            (db, ticket) => ticket.State = "new",
            (db, ticket) => db.Entry(ticket).State = EntityState.Detached,
            (db, ticket) => db.Entry(ticket).State = EntityState.Unchanged,
            (db, ticket) => db.Entry(ticket).Reload(),
        ];
        foreach (Action<MainDb, Ticket> way in undo)
        {
            await host.WorkAsync(async workflows =>
            {
                await using MainDb db = host.Context();
                Ticket ticket = await ReadAsync(db, id);
                await workflows.MoveAsync(
                    db,
                    ticket,
                    "close",
                    Anna,
                    null,
                    default
                );
                way(db, ticket);
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    db.SaveChangesAsync()
                );
            });
        }
        Assert.Empty(await host.NotesAsync());
        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    [Fact]
    public async Task A_save_that_another_interceptor_stops_blocks_the_context()
    {
        var stop = new StopSave();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options.AddInterceptors(stop)
                        ),
                }
            );
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "wait",
                Anna,
                null,
                default
            );
            stop.Now = true;
            await Assert.ThrowsAsync<TimeoutException>(() =>
                db.SaveChangesAsync()
            );
            stop.Now = false;
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                db.SaveChangesAsync()
            );
        });
    }

    [Fact]
    public async Task A_conflict_without_a_move_does_not_block_the_context()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await using MainDb db = host.Context();
        Ticket ticket = await ReadAsync(db, id);
        ticket.Subject = "Mine";
        await MoveAsync(host, id, "wait");

        await Assert.ThrowsAsync<DbUpdateConcurrencyException>(() =>
            db.SaveChangesAsync()
        );
        await db.Entry(ticket).ReloadAsync();
        ticket.Subject = "Mine";
        await db.SaveChangesAsync();

        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("waiting", "Mine"), (stored.State, stored.Subject));
    }

    [Fact]
    public async Task An_action_neither_saves_nor_moves()
    {
        Func<WorkflowActionContext<Ticket>, Task> body = _ =>
            Task.CompletedTask;
        IWorkflows? inner = null;
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Before = services =>
                        services.AddSingleton(
                            new ScriptBody(context => body(context))
                        ),
                }
            );
        await host.PublishAsync(
            Definition(Go("""{ "action": "script" }""")),
            2
        );
        Guid id = await host.TicketAsync();
        Guid other = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            inner = workflows;
            foreach (
                Func<WorkflowActionContext<Ticket>, Task> wrong in new Func<
                    WorkflowActionContext<Ticket>,
                    Task
                >[]
                {
                    context => context.Db.SaveChangesAsync(),
                    async context =>
                        await inner.MoveAsync(
                            context.Db,
                            await ReadAsync(context.Db, other),
                            "wait",
                            Anna,
                            null,
                            default
                        ),
                    context =>
                    {
                        context.Entity.State = "closed";
                        return Task.CompletedTask;
                    },
                }
            )
            {
                body = wrong;
                await using MainDb db = host.Context();
                await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                    await workflows.MoveAsync(
                        db,
                        await ReadAsync(db, id),
                        "go",
                        Anna,
                        null,
                        default
                    )
                );
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    db.SaveChangesAsync()
                );
            }
        });
        Assert.Equal("new", (await host.StoredAsync(id)).State);
        Assert.Equal("new", (await host.StoredAsync(other)).State);

        // One that deletes the entity is saved with the rest.
        body = context =>
        {
            context.Db.Remove(context.Entity);
            return Task.CompletedTask;
        };
        await MoveAsync(host, id, "go");
        await using MainDb left = host.Context();
        Assert.Equal(other, (await left.Set<Ticket>().SingleAsync()).Id);
    }

    [Fact]
    public async Task The_floor_of_an_action_counts_for_a_trigger_too()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.PublishAsync(
            Definition(
                Go("""{ "action": "refund" }""", key: "pay")
                    + """, { "key": "auto", "from": ["new"], "to": "waiting", "label": { "en": "Auto" }, "trigger": "answered", "then": [{ "action": "refund" }] }"""
            ),
            2
        );
        Guid id = await host.TicketAsync();
        async Task<WorkflowMove?> AnswerAsync()
        {
            WorkflowMove? move = null;
            await host.WorkAsync(async workflows =>
            {
                await using MainDb db = host.Context();
                move = await workflows.TriggerAsync(
                    db,
                    await ReadAsync(db, id),
                    "answered",
                    Job,
                    default
                );
                await workflows.SaveAsync(db, default);
            });
            return move;
        }

        Assert.Equal(
            WorkflowErrors.NotAllowed,
            await CodeAsync(() => MoveAsync(host, id, "pay"))
        );
        Assert.Equal(WorkflowErrors.NotAllowed, await CodeAsync(AnswerAsync));

        host.Roles.Held.Add((Job.Subject, Refund));
        WorkflowMove? made = await AnswerAsync();
        Assert.Equal("trigger:answered", made!.Authority);
        Assert.Equal(["refund"], await host.NotesAsync());
        // From waiting, the same report leads back; from new it was the other transition.
        Assert.Equal("reopen", (await AnswerAsync())!.Transition);
    }

    [Fact]
    public async Task A_trigger_without_an_answer_changes_nothing()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            Assert.Null(
                await workflows.TriggerAsync(
                    db,
                    ticket,
                    "answered",
                    Job,
                    default
                )
            );
            Assert.False(db.ChangeTracker.HasChanges());
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.TriggerAsync(db, ticket, "unknown", Job, default)
            );
        });
    }

    [Fact]
    public async Task A_state_that_the_workflow_lacks_is_repaired_by_a_placement()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await using (MainDb db = host.Context())
        {
            await db.Set<Ticket>()
                .ExecuteUpdateAsync(set =>
                    set.SetProperty(ticket => ticket.State, "gone")
                );
        }
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            WorkflowView view = await workflows.ViewAsync(
                db,
                ticket,
                Anna,
                null,
                default
            );
            Assert.Equal("gone", view.State.Label);
            Assert.Empty(view.Transitions);
            Assert.Equal(
                WorkflowErrors.OtherState,
                await CodeAsync(() =>
                    workflows.MoveAsync(db, ticket, "wait", Anna, null, default)
                )
            );
            foreach (string state in NotEntered)
            {
                Assert.Equal(
                    WorkflowErrors.OtherState,
                    await CodeAsync(() =>
                        workflows.PlaceAsync(db, ticket, state, Job, default)
                    )
                );
            }
            WorkflowMove move = await workflows.PlaceAsync(
                db,
                ticket,
                "waiting",
                Job,
                default
            );
            Assert.Equal(("gone", "place"), (move.From, move.Authority));
            await workflows.SaveAsync(db, default);
        });
        Assert.Equal("waiting", (await host.StoredAsync(id)).State);
    }

    [Fact]
    public async Task A_placement_in_the_same_state_still_meets_a_conflict()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.PlaceAsync(db, ticket, "new", Job, default);
            await workflows.SaveAsync(db, default);

            await workflows.PlaceAsync(db, ticket, "new", Job, default);
            await MoveAsync(host, id, "wait");
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(db, default))
            );
        });
    }

    [Fact]
    public async Task Custom_fields_are_read_when_a_transition_names_them()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.PublishAsync(
            Definition(
                Go(
                    Mail("{custom.size}"),
                    when: """ "when": { "all": [{ "field": "custom.size", "is": "more", "value": 3 }] }, """
                )
                    + ","
                    + Go(
                        "",
                        when: """ "when": { "all": [{ "field": "custom.friend", "is": "not-empty" }] }, """,
                        key: "friend"
                    )
            ),
            2
        );
        Guid id = await host.TicketAsync();

        // A value that was not returned is empty, and one of another type cannot be read.
        Assert.Equal(
            WorkflowErrors.ConditionNotMet,
            await CodeAsync(() => MoveAsync(host, id, "go"))
        );
        host.Fields.Values["size"] = "big";
        Assert.Equal(
            WorkflowErrors.Broken,
            await CodeAsync(() => MoveAsync(host, id, "go"))
        );

        // One field that cannot be used does not stop the others.
        for (int count = 0; count < 2; count++)
        {
            Assert.Equal(
                WorkflowErrors.Broken,
                await CodeAsync(() => MoveAsync(host, id, "friend"))
            );
        }
        Assert.Single(host.Logs.Lines, line =>
            line.Contains("custom field friend", StringComparison.Ordinal)
        );
        host.Fields.Values["size"] = 5;
        await MoveAsync(host, id, "go");
        Assert.Equal(["nobody: 5"], await host.NotesAsync());

        host.Fields.Declared.Clear();
        Guid later = await host.TicketAsync();
        Assert.Equal(
            WorkflowErrors.Broken,
            await CodeAsync(() => MoveAsync(host, later, "go"))
        );
        await MoveAsync(host, later, "wait");
    }

    [Fact]
    public async Task Options_of_the_host_are_those_of_the_scope()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await host.PublishAsync(
            Definition(
                Go(
                    Mail("{category}"),
                    when: """ "when": { "all": [{ "field": "category", "is": "one-of", "value": ["printers"] }] }, """
                )
            ),
            2
        );
        Guid id = await host.TicketAsync(change: ticket =>
            ticket.CategoryId = "printers"
        );

        await MoveAsync(host, id, "go");

        Assert.Equal(["nobody: Printers of " + Scope], await host.NotesAsync());
    }

    [Fact]
    public async Task A_first_version_is_checked_and_a_variant_keeps_the_states()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Options = options => options.MaximumWorkflows = 2,
                }
            );
        WorkflowException invalid = await Assert.ThrowsAsync<WorkflowException>(
            () =>
                host.SeedAsync(
                    Definition(Go("", """{ "role": "nobody" }""")),
                    "bug"
                )
        );
        Assert.Equal(WorkflowErrors.Invalid, invalid.Code);
        invalid = await Assert.ThrowsAsync<WorkflowException>(() =>
            host.SeedAsync(
                """
                { "languages": ["en"], "start": { "to": "new" }, "transitions": [],
                  "states": [{ "key": "new", "label": { "en": "New" }, "category": "to-do" }] }
                """,
                "bug"
            )
        );
        Assert.Equal(3, invalid.Problems.Count);

        Assert.True(
            await host.SeedAsync(
                Definition(Go("", """{ "role": "lead" }""")),
                "bug"
            )
        );
        Assert.Equal(
            WorkflowErrors.LimitReached,
            await CodeAsync(() => host.SeedAsync(Definition(), "task"))
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.SeedAsync(Definition(), "no key")
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.SeedAsync(Definition(), kind: "deal")
        );
        Assert.Equal(
            WorkflowErrors.NotFound,
            await CodeAsync(() =>
                host.SeedAsync(Definition(), scope: "no scope")
            )
        );
    }

    [Fact]
    public async Task A_variant_without_a_published_version_uses_the_shared_one()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        await using (MainDb db = host.Context())
        {
            db.Add(
                new WorkflowRecord
                {
                    Id = Guid.NewGuid(),
                    KeyHash = WorkflowRecord.Hash(Scope, "ticket", "bug"),
                    Scope = Scope,
                    Kind = "ticket",
                    Variant = "bug",
                    Draft = "{}",
                    Revision = 1,
                }
            );
            await db.SaveChangesAsync();
        }
        Guid id = await host.TicketAsync(change: ticket =>
            ticket.TypeKey = "bug"
        );
        Assert.Equal("waiting", (await MoveAsync(host, id, "wait")).To);
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            Assert.Equal(
                ["Nuovo", "Waiting", "Chiuso", "Old"],
                (
                    await workflows.StatesAsync<Ticket>(
                        db,
                        Scope,
                        "bug",
                        "it",
                        default
                    )
                ).Select(state => state.Label)
            );
        });
    }

    [Fact]
    public async Task A_seed_and_a_removal_whose_commit_was_not_answered()
    {
        var commit = new FailingCommit();
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup
                {
                    Seed = false,
                    After = services =>
                        services.ConfigureDbContext<MainDb>(options =>
                            options
                                .UseSqlite(sqlite =>
                                    sqlite.ExecutionStrategy(
                                        dependencies => new RetryingStrategy(
                                            dependencies
                                        )
                                    )
                                )
                                .AddInterceptors(commit)
                        ),
                }
            );
        commit.Arm(afterCommit: true);

        // The retry meets the row of the first try: it is ours, not one of another node.
        Assert.True(await host.SeedAsync(Definition()));
        Assert.False(commit.Armed);
        Assert.False(await host.SeedAsync(Definition()));

        commit.Arm();
        await host.WithManagementAsync(async management =>
        {
            await management.RemoveScopeAsync(Scope, default);
            return true;
        });
        Assert.False(commit.Armed);
        await using MainDb db = host.Context();
        Assert.Empty(await db.Set<WorkflowRecord>().ToListAsync());
        Assert.Empty(await db.Set<WorkflowVersionRecord>().ToListAsync());
    }

    [Fact]
    public async Task A_version_is_parsed_once_and_left_when_another_follows()
    {
        await using HelpdeskHost<MainDb> host = await StartAsync();
        WorkflowVersions versions =
            host.Services.GetRequiredService<WorkflowVersions>();
        Guid id = await host.TicketAsync();
        host.Commands.Clear();
        await ButtonsAsync(host, id);
        Assert.DoesNotContain(host.Commands, command =>
            command.Contains("Definition", StringComparison.Ordinal)
        );
        // The entity, and the number of the version.
        Assert.Equal(2, host.Commands.Count);
        Assert.Equal(1, versions.Definitions.Count);

        await using MainDb db = host.Context();
        WorkflowRecord workflow = await db.Set<WorkflowRecord>().SingleAsync();
        workflow.Version = 2;
        db.Add(Version(workflow.Id, 2, Definition()));
        await db.SaveChangesAsync();
        Assert.Equal(2, (await InForceAsync(versions, db, Scope)).Number);
        Assert.Equal(1, versions.Definitions.Count);
        Assert.Equal(
            Math.Max(
                Definition().Length,
                WorkflowCache<WorkflowDefinition>.MinimumWeight
            ),
            versions.Definitions.Weight
        );
    }

    [Fact]
    public async Task The_parsed_versions_have_a_weight_and_leave_when_idle()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(
                server: false,
                seed: false
            );
        WorkflowVersions versions =
            host.Services.GetRequiredService<WorkflowVersions>();
        await using MainDb db = host.Context();
        int most =
            WorkflowVersions.MaximumWeight
            / WorkflowCache<WorkflowDefinition>.MinimumWeight;
        for (int index = 0; index <= most; index++)
        {
            Add(db, Tenant(index), "", Definition());
        }
        await db.SaveChangesAsync();
        for (int index = 0; index < most; index++)
        {
            host.Clock.Advance(TimeSpan.FromSeconds(1));
            await InForceAsync(versions, db, Tenant(index));
        }
        Assert.Equal(most, versions.Definitions.Count);

        // The one that waited longest leaves, and not the one that was just used.
        host.Clock.Advance(TimeSpan.FromSeconds(1));
        await InForceAsync(versions, db, Tenant(0));
        await InForceAsync(versions, db, Tenant(most));
        Assert.Equal(most, versions.Definitions.Count);
        Assert.Equal(
            WorkflowVersions.MaximumWeight,
            versions.Definitions.Weight
        );
        Assert.True(await IsKeptAsync(host, versions, db, Tenant(0)));
        Assert.False(await IsKeptAsync(host, versions, db, Tenant(1)));

        host.Clock.Advance(WorkflowCache<WorkflowDefinition>.Idle);
        await InForceAsync(versions, db, Tenant(2));
        Assert.Equal(1, versions.Definitions.Count);
    }

    [Fact]
    public async Task A_scope_with_large_workflows_gives_way_first()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(
                server: false,
                seed: false
            );
        WorkflowVersions versions =
            host.Services.GetRequiredService<WorkflowVersions>();
        await using MainDb db = host.Context();
        // Blanks count as the rest of the text.
        string large = Definition().PadRight(WorkflowLimits.MaximumBytes);
        int many = WorkflowVersions.MaximumWeight / large.Length + 4;
        Add(db, Tenant(0), "", Definition());
        Add(db, Tenant(1), "", large);
        for (int index = 0; index < many; index++)
        {
            Add(db, Scope, "v" + Text(index), large);
        }
        await db.SaveChangesAsync();
        await InForceAsync(versions, db, Tenant(0));
        await InForceAsync(versions, db, Tenant(1));
        for (int index = 0; index < many; index++)
        {
            host.Clock.Advance(TimeSpan.FromSeconds(1));
            await InForceAsync(versions, db, Scope, "v" + Text(index));
            Assert.InRange(
                versions.Definitions.Weight,
                1,
                WorkflowVersions.MaximumWeight
            );
        }

        Assert.True(await IsKeptAsync(host, versions, db, Tenant(0)));
        Assert.True(await IsKeptAsync(host, versions, db, Tenant(1)));
        Assert.False(await IsKeptAsync(host, versions, db, Scope, "v0"));
    }

    [Fact]
    public async Task A_filter_reads_the_definitions_of_a_large_scope_once()
    {
        await using HelpdeskHost<MainDb> host =
            await WorkflowManagementScenarios.StartAsync(
                server: false,
                seed: false
            );
        WorkflowVersions versions =
            host.Services.GetRequiredService<WorkflowVersions>();
        await using MainDb db = host.Context();
        string large = Definition().PadRight(WorkflowLimits.MaximumBytes);
        int many = WorkflowVersions.MaximumWeight / large.Length + 4;
        Add(db, Scope, "", large);
        for (int index = 1; index < many; index++)
        {
            Add(db, Scope, "v" + Text(index), large);
        }
        Add(db, Tenant(0), "", Definition());
        await db.SaveChangesAsync();
        await InForceAsync(versions, db, Tenant(0));

        IReadOnlyList<WorkflowChoice> first = await ChooseAsync(versions, db);
        host.Commands.Clear();
        IReadOnlyList<WorkflowChoice> second = await ChooseAsync(versions, db);

        Assert.DoesNotContain(host.Commands, command =>
            command.Contains("Definition", StringComparison.Ordinal)
        );
        Assert.Equal(many, second.Count);
        Assert.All(second, choice =>
            Assert.Equal(["closed", "old"], choice.States)
        );
        Assert.Equal(
            first.Select(choice => choice.Variant),
            second.Select(choice => choice.Variant)
        );
        // Nor did it push out the definition that a move of another scope needs.
        Assert.Equal(1, versions.Definitions.Count);
        Assert.True(await IsKeptAsync(host, versions, db, Tenant(0)));

        // A new version is read again, and takes the place of the last one.
        WorkflowRecord workflow = await db.Set<WorkflowRecord>()
            .SingleAsync(row => row.Scope == Scope && row.Variant == "v1");
        workflow.Version = 2;
        db.Add(
            Version(
                workflow.Id,
                2,
                Definition()
                    .Replace("\"done\"", "\"to-do\"", StringComparison.Ordinal)
            )
        );
        await db.SaveChangesAsync();
        Assert.Empty(
            Assert
                .Single(await ChooseAsync(versions, db), choice =>
                    choice.Variant == "v1"
                )
                .States
        );
        Assert.Equal(many, versions.States.Count);
    }

    private static Task<IReadOnlyList<WorkflowChoice>> ChooseAsync(
        WorkflowVersions versions,
        MainDb db
    ) =>
        versions.ChooseAsync(
            db,
            Scope,
            "ticket",
            state => state.Category == WorkflowCategory.Done,
            default
        );

    private static async Task<bool> IsKeptAsync(
        HelpdeskHost<MainDb> host,
        WorkflowVersions versions,
        MainDb db,
        string scope,
        string? variant = null
    )
    {
        host.Commands.Clear();
        await InForceAsync(versions, db, scope, variant);
        return host.Commands.Count == 1;
    }

    private static Task<WorkflowInForce> InForceAsync(
        WorkflowVersions versions,
        MainDb db,
        string scope,
        string? variant = null
    ) => versions.ReadAsync(db, scope, "ticket", variant, default);

    private static void Add(
        MainDb db,
        string scope,
        string variant,
        string definition
    )
    {
        var workflow = new WorkflowRecord
        {
            Id = Guid.NewGuid(),
            KeyHash = WorkflowRecord.Hash(scope, "ticket", variant),
            Scope = scope,
            Kind = "ticket",
            Variant = variant,
            Version = 1,
        };
        db.Add(workflow);
        db.Add(Version(workflow.Id, 1, definition));
    }

    private static WorkflowVersionRecord Version(
        Guid workflow,
        int number,
        string definition
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            WorkflowId = workflow,
            Number = number,
            Definition = definition,
        };

    private static string Tenant(int index) => "company:" + Text(index);

    private static string Text(int index) =>
        index.ToString(CultureInfo.InvariantCulture);

    private sealed class StopSave : SaveChangesInterceptor
    {
        public bool Now { get; set; }

        public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
            DbContextEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        ) => Now ? throw new TimeoutException() : ValueTask.FromResult(result);
    }
}
