using System.Diagnostics.Metrics;
using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Application.Auditing;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

// What a move sends and what the audit keeps of it, on SQLite and again on the test server.
internal static class SendScenarios
{
    // Two states and a transition.
    public const string Simple = """
        { "languages": ["en"], "start": { "to": "new" },
          "states": [
            { "key": "new", "label": { "en": "New" }, "category": "to-do" },
            { "key": "waiting", "label": { "en": "Waiting" }, "category": "in-progress" }
          ],
          "transitions": [
            { "key": "go", "from": ["new"], "to": "waiting", "label": { "en": "Go" }, "who": [{ "everyone": true }] }
          ] }
        """;

    private const string Hook = """{ "webhook": "ticket.moved" }""";
    private const string Act = """{ "action": "script" }""";
    private const string Assignee = """{ "person": "assignee" }""";
    private const string Lead = """{ "role": "lead" }""";

    private static readonly string Letter = MailTo(
        "customer",
        "Moved: {subject}"
    );
    private static readonly string Everything = string.Join(
        ',',
        Notify(Assignee),
        Letter,
        Hook
    );

    public static string Notify(params string[] to) =>
        $$"""
            { "notify": { "to": [{{string.Join(',', to)}}],
              "title": { "en": "Moved: {subject}", "it": "Mosso: {subject}" },
              "text": { "en": "{move.from}, then {move.to}", "it": "{move.from}, poi {move.to}" } } }
            """;

    public static string MailTo(string field, string title) =>
        $$"""
            { "mail": { "to": "{{field}}",
              "title": { "en": "{{title}}", "it": "{{title.Replace(
                "Moved",
                "Mosso",
                StringComparison.Ordinal
            )}}" },
              "text": { "en": "{move.from}, then {move.to}", "it": "{move.from}, poi {move.to}" } } }
            """;

    public static async Task What_a_move_sends_is_saved_with_it(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Guid id = await host.TicketAsync(change: Whole);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "go",
                Anna,
                "it",
                default
            );
            Assert.True((await SentAsync(host)).IsEmpty);
            await workflows.SaveAsync(db, default);
        });

        Sent sent = await SentAsync(host);
        Assert.Equal(
            [
                "bruno by anna: en Moved: Printer on fire, New, then Waiting"
                    + " | it Mosso: Printer on fire, Nuovo, poi Waiting /tickets/"
                    + id,
            ],
            sent.Notifications
        );
        Assert.Equal(
            [
                "rita@example.com it-CH mailbox:acme "
                    + """{"title":"Mosso: Printer on fire","text":"Nuovo, poi Waiting","link":"/tickets/"""
                    + id
                    + "\"}",
            ],
            sent.Mails
        );
        Assert.Equal(
            [
                """company:acme ticket.moved {"subject":"Printer on fire","from":"new","to":"waiting"} about bruno""",
            ],
            sent.Webhooks
        );
        Assert.Equal(
            [Entry(id, "everyone", Sent.Move("new", "waiting", "go"))],
            sent.Entries
        );
    }

    // Named twice, on the team and in the role, and still told nothing.
    public static async Task The_person_who_made_the_move_is_told_nothing(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Notify(Assignee, """{ "person": "team" }""", Lead)
        );
        var team = Guid.NewGuid();
        await using (SendDb db = host.Context())
        {
            db.AddRange(
                new TeamMember { TeamId = team, UserId = WorkflowFixture.Anna },
                new TeamMember { TeamId = team, UserId = WorkflowFixture.Bruno }
            );
            await db.SaveChangesAsync();
        }
        Guid own = await host.TicketAsync(change: ticket =>
        {
            ticket.TeamId = team;
            ticket.AssigneeId = WorkflowFixture.Anna;
        });

        await MoveAsync(host, own);

        Sent sent = await SentAsync(host);
        Assert.Equal(2, sent.Notifications.Length);
        Assert.StartsWith(
            "bruno by anna",
            sent.Notifications[0],
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            "lead by anna",
            sent.Notifications[1],
            StringComparison.Ordinal
        );
        Assert.Equal(0, await UnreadAsync(host, WorkflowFixture.Anna));
        Assert.Equal(2, await UnreadAsync(host, WorkflowFixture.Bruno));

        // Bruno is the assignee and on the team, and hears of it once.
        Guid other = await host.TicketAsync(change: ticket =>
        {
            ticket.TeamId = team;
            ticket.AssigneeId = WorkflowFixture.Bruno;
        });
        await MoveAsync(host, other);
        Assert.Equal(4, (await SentAsync(host)).Notifications.Length);
        Assert.Equal(4, await UnreadAsync(host, WorkflowFixture.Bruno));
    }

    // No effect is taken for a repetition of another one.
    public static async Task The_same_effect_twice_sends_twice(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything + "," + Everything
        );
        Guid id = await host.TicketAsync(change: Whole);

        await MoveAsync(host, id);

        Sent sent = await SentAsync(host);
        Assert.Equal(
            (2, 2, 2, 1),
            (
                sent.Notifications.Length,
                sent.Mails.Length,
                sent.Webhooks.Length,
                sent.Entries.Length
            )
        );
    }

    public static async Task An_empty_recipient_is_skipped_and_counted(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Notify(Assignee, """{ "person": "team" }""")
                + ","
                + Letter
                + ","
                + Hook
        );
        Guid id = await host.TicketAsync(change: ticket =>
            ticket.RequesterEmail = "  "
        );
        using var skipped = new Skipped();

        await MoveAsync(host, id);

        Assert.Equal(
            ["effect notify 1", "effect notify 1", "effect mail 1"],
            skipped.Lines
        );
        Sent sent = await SentAsync(host);
        Assert.Empty(sent.Notifications);
        Assert.Empty(sent.Mails);
        Assert.Single(sent.Webhooks);
        Assert.Equal("waiting", (await host.StoredAsync(id)).State);
    }

    public static async Task An_address_the_outbox_refuses_is_skipped(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        string longest = new string('a', 308) + "@example.com";
        foreach (
            string address in new[]
            {
                "a" + longest,
                "rita@example.com\r\nBcc: all@example.com",
                "rita@example.com\u0085",
            }
        )
        {
            Guid id = await host.TicketAsync(change: ticket =>
            {
                Whole(ticket);
                ticket.RequesterEmail = address;
            });
            using var skipped = new Skipped();

            await MoveAsync(host, id);

            Assert.Equal(["effect mail 1"], skipped.Lines);
            Assert.Equal("waiting", (await host.StoredAsync(id)).State);
        }
        Guid last = await host.TicketAsync(change: ticket =>
        {
            Whole(ticket);
            ticket.RequesterEmail = longest;
        });
        await MoveAsync(host, last);

        Sent sent = await SentAsync(host);
        Assert.Equal((4, 4), (sent.Notifications.Length, sent.Webhooks.Length));
        Assert.StartsWith(
            longest,
            Assert.Single(sent.Mails),
            StringComparison.Ordinal
        );
    }

    public static async Task Recipients_are_those_after_the_action(bool server)
    {
        var parts = new SendParts
        {
            Change = ticket =>
            {
                ticket.AssigneeId = WorkflowFixture.Bruno;
                ticket.RequesterEmail = "sara@example.com";
                // No locale at all: the first language, and the move goes on.
                ticket.RequesterLocale = "en_US.UTF-8";
                ticket.Subject = "Changed";
            },
        };
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Act + "," + Everything
        );
        Guid id = await host.TicketAsync(change: ticket =>
        {
            Whole(ticket);
            ticket.AssigneeId = null;
        });

        await MoveAsync(host, id);

        Sent sent = await SentAsync(host);
        Assert.StartsWith(
            "bruno by anna: en Moved: Changed,",
            Assert.Single(sent.Notifications),
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            """sara@example.com none mailbox:acme {"title":"Moved: Changed",""",
            Assert.Single(sent.Mails),
            StringComparison.Ordinal
        );
        Assert.EndsWith(
            "about bruno",
            Assert.Single(sent.Webhooks),
            StringComparison.Ordinal
        );
    }

    // Refused when it is published, and at the move when the code took the field out of the texts later.
    public static async Task A_field_for_conditions_is_never_in_a_text(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        foreach (
            string effect in new[]
            {
                MailTo("customer", "It is {margin}"),
                Notify(Assignee)
                    .Replace(
                        "{move.from}",
                        "{margin}",
                        StringComparison.Ordinal
                    ),
            }
        )
        {
            WorkflowException refused =
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    host.SeedAsync(Definition(Go(effect)), "bug")
                );
            Assert.All(refused.Problems, problem =>
                Assert.Equal(WorkflowProblems.WrongField, problem.Code)
            );
            Assert.NotEmpty(refused.Problems);
        }
        await host.PublishAsync(
            Definition(
                Go(Everything + "," + MailTo("customer", "It is {margin}"))
            ),
            2
        );
        Guid id = await host.TicketAsync(change: ticket =>
        {
            Whole(ticket);
            ticket.Impact = 4711;
        });

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            Assert.Equal(
                WorkflowErrors.Broken,
                await CodeAsync(() =>
                    workflows.MoveAsync(db, ticket, "go", Anna, null, default)
                )
            );
            // Refused before anything changed, so the context goes on.
            ticket.Subject = "Saved";
            await db.SaveChangesAsync();
        });

        Assert.True((await SentAsync(host)).IsEmpty);
        Ticket stored = await host.StoredAsync(id);
        Assert.Equal(("new", "Saved"), (stored.State, stored.Subject));
    }

    // The workflow speaks German and Italian, the host now Italian and French.
    public static async Task Texts_follow_the_languages_the_host_has_now(
        bool server
    )
    {
        var parts = new SendParts { Locales = ["it", "fr"] };
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        await host.PublishAsync(
            Definition(Go(Everything))
                .Replace("\"en\"", "\"de\"", StringComparison.Ordinal),
            2
        );
        Guid id = await host.TicketAsync(change: Whole);

        await MoveAsync(host, id);

        Assert.Equal(
            "bruno by anna: fr Moved: Printer on fire, New, then Waiting"
                + " | it Mosso: Printer on fire, Nuovo, poi Waiting /tickets/"
                + id,
            Assert.Single((await SentAsync(host)).Notifications)
        );
    }

    public static async Task A_mail_that_replaces_another_refuses_the_move(
        bool server
    )
    {
        var parts = new SendParts { SupersedeKey = "ticket" };
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Letter
        );
        Guid id = await host.TicketAsync(change: Whole);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    workflows.MoveAsync(db, ticket, "go", Anna, null, default)
                );
            Assert.Contains("SupersedeKey", error.Message);
        });

        Assert.True((await SentAsync(host)).IsEmpty);
    }

    // The limiter that ships takes no context with changes, and none without a transaction.
    public static async Task Moves_do_not_spend_the_budget(bool server)
    {
        var parts = new SendParts { Budget = 1 };
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Notify(Assignee, Lead)
        );
        await using AsyncServiceScope request =
            host.Services.CreateAsyncScope();
        SendDb scoped = request.ServiceProvider.GetRequiredService<SendDb>();
        INotificationWriter writer =
            request.ServiceProvider.GetRequiredService<INotificationWriter>();
        InboxPublication own = new(
            Scope,
            SendParts.App,
            SendParts.Type,
            InboxAudience.ForGroup("lead"),
            "first"
        )
        {
            Texts = [new InboxPublicationText("en", "First", "")],
        };
        await using (
            IDbContextTransaction transaction =
                await scoped.Database.BeginTransactionAsync()
        )
        {
            await writer.PublishAsync(own, scoped);
            await scoped.SaveChangesAsync();
            NotificationException full =
                await Assert.ThrowsAsync<NotificationException>(() =>
                    writer.PublishAsync(
                        own with
                        {
                            SourceKey = "second",
                        },
                        scoped
                    )
                );
            Assert.Equal(ActionLimits.ErrorCode, full.Code);
            await transaction.CommitAsync();
        }
        IWorkflows workflows =
            request.ServiceProvider.GetRequiredService<IWorkflows>();
        await using SendDb made = host.Context();

        foreach (SendDb db in new[] { scoped, made })
        {
            foreach (bool open in new[] { true, false })
            {
                Guid id = await host.TicketAsync(change: Whole);
                await using IDbContextTransaction? transaction = open
                    ? await db.Database.BeginTransactionAsync()
                    : null;
                await workflows.MoveAsync(
                    db,
                    await ReadAsync(db, id),
                    "go",
                    Anna,
                    null,
                    default
                );
                await workflows.SaveAsync(db, default);
                if (transaction is not null)
                {
                    await transaction.CommitAsync();
                }
                Assert.Equal("waiting", (await host.StoredAsync(id)).State);
            }
        }

        // One of the host, and for each move Bruno and the role.
        Assert.Equal(9, (await SentAsync(host)).Notifications.Length);
    }

    public static async Task Many_people_cost_no_more_commands(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Notify("""{ "person": "team" }""")
        );
        var commands = new List<int>();
        // The first move also reads the definition.
        foreach (int people in new[] { 1, 1, 100 })
        {
            Guid team = await TeamAsync(host, people);
            Guid id = await host.TicketAsync(change: ticket =>
                ticket.TeamId = team
            );
            await host.WorkAsync(async workflows =>
            {
                await using SendDb db = host.Context();
                Ticket ticket = await ReadAsync(db, id);
                host.Commands.Clear();
                await workflows.MoveAsync(
                    db,
                    ticket,
                    "go",
                    Anna,
                    null,
                    default
                );
                commands.Add(host.Commands.Count);
                await workflows.SaveAsync(db, default);
            });
        }

        Assert.Equal(commands[1], commands[2]);
        Assert.Equal(102, (await SentAsync(host)).Notifications.Length);
    }

    // The person who makes the move and one named twice do not count.
    public static async Task Too_many_people_refuse_the_move(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Notify(Assignee, """{ "person": "team" }""", Lead)
        );
        Guid team = await TeamAsync(
            host,
            998,
            WorkflowFixture.Anna,
            WorkflowFixture.Bruno
        );
        void Join(Ticket ticket)
        {
            ticket.TeamId = team;
            ticket.AssigneeId = WorkflowFixture.Bruno;
        }
        Guid over = await host.TicketAsync(change: Join);
        Guid most = await host.TicketAsync(change: Join);
        await AddAsync(host, team, Guid.NewGuid());

        await MoveAsync(host, most);

        Assert.Equal(1001, (await SentAsync(host)).Notifications.Length);
        await AddAsync(host, team, Guid.NewGuid());
        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, over);
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    workflows.MoveAsync(db, ticket, "go", Anna, null, default)
                );
            Assert.Contains("notify a role instead", error.Message);
            Assert.Empty(db.ChangeTracker.Entries<NotificationRecord>());
            await AssertBlockedAsync(workflows, db);
        });
        Assert.Equal("new", (await host.StoredAsync(over)).State);
    }

    // The one that fails is the last, so the rows of all the others are already there.
    public static async Task A_failure_leaves_nothing(string last, bool server)
    {
        var parts = new SendParts();
        string tell = Notify(Assignee);
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            string.Join(
                ',',
                last switch
                {
                    "notify" => [Letter, Hook, Act, tell],
                    "mail" => [tell, Hook, Act, Letter],
                    "webhook" => [tell, Letter, Act, Hook],
                    _ => new[] { tell, Letter, Hook, Act },
                }
            )
        );
        Guid id = await host.TicketAsync(change: Whole);
        AuditActor? actor = parts.Actor;
        switch (last)
        {
            case "notify":
                // No path and no address of the host.
                parts.Link = "tickets/";
                break;
            case "mail":
                parts.MailFailure = new TimeoutException();
                break;
            case "webhook":
                parts.WebhookFailure = new TimeoutException();
                break;
            case "action":
                parts.ActionFailure = new TimeoutException();
                break;
            default:
                parts.Actor = null;
                break;
        }

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            Exception? error = await Record.ExceptionAsync(() =>
                workflows.MoveAsync(db, ticket, "go", Anna, null, default)
            );
            switch (last)
            {
                case "notify":
                    Assert.IsType<ArgumentException>(error);
                    break;
                case "audit":
                    Assert.Equal(
                        AuditErrorCodes.ActorMissing,
                        Assert.IsType<AuditException>(error).Code
                    );
                    break;
                default:
                    Assert.IsType<TimeoutException>(error);
                    break;
            }
            (parts.Link, parts.Actor) = ("/tickets/", actor);
            parts.MailFailure =
                parts.WebhookFailure =
                parts.ActionFailure =
                    null;
            await AssertBlockedAsync(workflows, db);
            Assert.True((await SentAsync(host)).IsEmpty);
            Assert.Equal("new", (await host.StoredAsync(id)).State);

            // Read again, the ticket moves and everything is there once.
            db.ChangeTracker.Clear();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "go",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
        });

        await AssertOnceAsync(host);
    }

    public static async Task A_rollback_takes_back_what_was_sent(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Guid id = await host.TicketAsync(change: Whole);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "go",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
            Sent inside = await Sent.ReadAsync(db);
            Assert.False(inside.IsEmpty);
            await transaction.RollbackAsync();
        });

        Assert.True((await SentAsync(host)).IsEmpty);
        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    // Both read "new" and both move: the second save writes none of its rows.
    public static async Task Of_two_moves_one_sends(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Guid id = await host.TicketAsync(change: Whole);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb first = host.Context();
            await using SendDb second = host.Context();
            foreach (SendDb db in new[] { first, second })
            {
                await workflows.MoveAsync(
                    db,
                    await ReadAsync(db, id),
                    "go",
                    Anna,
                    null,
                    default
                );
            }
            await workflows.SaveAsync(first, default);
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(second, default))
            );
            await AssertBlockedAsync(workflows, second);
        });

        await AssertOnceAsync(host);
    }

    public static async Task A_parent_and_a_subtask_have_an_entry_each(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Guid parent = await host.TicketAsync(change: Whole);
        Guid child = await host.TicketAsync(change: ticket =>
        {
            Closable(ticket);
            ticket.ParentId = parent;
        });

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, child),
                "close",
                Anna,
                null,
                default
            );
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, parent),
                "go",
                Bruno,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
        });

        Assert.Equal(
            [
                Entry(
                    child,
                    "person:assignee",
                    Sent.Move("new", "closed", "close")
                ),
                Entry(parent, "everyone", Sent.Move("new", "waiting", "go")),
            ],
            (await SentAsync(host)).Entries
        );
    }

    // The entry of the move and the captured one name the record in the same way.
    public static async Task The_entry_of_an_entity_with_a_composite_key(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Assert.True(await host.SeedAsync(Simple, kind: "claim"));

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            var claim = new Claim { CompanyId = Company, Number = 7 };
            db.Add(claim);
            WorkflowMove move = await workflows.StartAsync(
                db,
                claim,
                Anna,
                default
            );
            Assert.Equal("""["acme","7"]""", move.EntityKey);
            await workflows.SaveAsync(db, default);
            await workflows.MoveAsync(db, claim, "go", Anna, null, default);
            await workflows.SaveAsync(db, default);
        });

        const string record =
            """ claim-record ["acme",7] by the-host through """;
        Assert.Equal(
            [
                "Created"
                    + record
                    + "none: "
                    + """[{"name":"CompanyId","new":"acme"},{"name":"Number","new":7},{"name":"state","new":"new"}]""",
                "Created"
                    + record
                    + "start: "
                    + """[{"name":"state","new":"new"},{"name":"workflow.transition"},{"name":"workflow.version","new":1}]""",
                "Modified"
                    + record
                    + "everyone: "
                    + Sent.Move("new", "waiting", "go", "state"),
                "Modified"
                    + record
                    + "none: "
                    + """[{"name":"state","old":"new","new":"waiting"}]""",
            ],
            (await SentAsync(host)).Entries.Order(StringComparer.Ordinal)
        );
    }

    // Its start has the captured entry only. The state is excluded from the audit, and so is the transition.
    public static async Task The_entry_of_an_entity_whose_key_the_database_makes(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Assert.True(await host.SeedAsync(Simple, kind: "parcel"));
        int id = 0;

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            var parcel = new Parcel();
            db.Add(parcel);
            WorkflowMove move = await workflows.StartAsync(
                db,
                parcel,
                Anna,
                default
            );
            Assert.Equal("", move.EntityKey);
            await workflows.SaveAsync(db, default);
            id = parcel.Id;
            Assert.StartsWith(
                "Created Tasselli.Workflows.Tests.Parcel ["
                    + id
                    + "] by the-host through none",
                Assert.Single((await Sent.ReadAsync(db)).Entries),
                StringComparison.Ordinal
            );
            await workflows.MoveAsync(db, parcel, "go", Anna, null, default);
            await workflows.SaveAsync(db, default);
            await transaction.CommitAsync();
        });

        Assert.Contains(
            "Modified Tasselli.Workflows.Tests.Parcel ["
                + id
                + "] by the-host through everyone: "
                + """[{"name":"State","capture":"excluded"},{"name":"workflow.transition","capture":"excluded"},{"name":"workflow.version","new":1}]""",
            (await SentAsync(host)).Entries
        );
    }

    // The code that reports a trigger says who acts in the audit.
    public static async Task A_trigger_and_its_actor_in_the_audit(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server,
            Everything
        );
        Guid id = await host.TicketAsync("waiting");
        IAuditScope audits = host.Services.GetRequiredService<IAuditScope>();
        parts.Actor = null;

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            using IDisposable scope = audits.RunAs(
                new AuditActor("mail-reader", AuditActorKind.Service)
            );
            using IDisposable why = audits.Begin(new AuditReason("answer"));
            Assert.NotNull(
                await workflows.TriggerAsync(
                    db,
                    await ReadAsync(db, id),
                    "answered",
                    Job,
                    default
                )
            );
            await workflows.SaveAsync(db, default);
        });

        Assert.Equal(
            [
                "Modified ticket [\""
                    + id
                    + "\"] by mail-reader through trigger:answered: "
                    + Sent.Move("waiting", "new", "reopen"),
            ],
            (await SentAsync(host)).Entries
        );
        await using SendDb read = host.Context();
        Assert.Equal(
            "answer",
            (
                await read.Set<AuditEntryRecord>()
                    .SingleAsync(row =>
                        row.EntityType == "ticket" && row.Authority != "place"
                    )
            ).ReasonCode
        );
    }

    public static async Task A_start_sends_and_a_placement_only_leaves_an_entry(
        bool server
    )
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(parts.Setup(server));
        Assert.True(await host.SeedAsync(Starting(Everything)));
        var ticket = new Ticket { CompanyId = Company };
        Whole(ticket);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            db.Add(ticket);
            await workflows.StartAsync(db, ticket, Anna, default);
            await workflows.SaveAsync(db, default);
            await workflows.PlaceAsync(db, ticket, "closed", Anna, default);
            await workflows.SaveAsync(db, default);
        });

        await using SendDb read = host.Context();
        Sent sent = await Sent.ReadAsync(read, places: true);
        Assert.StartsWith(
            "bruno by anna: en Moved: Printer on fire, , then New | it",
            Assert.Single(sent.Notifications),
            StringComparison.Ordinal
        );
        Assert.Single(sent.Mails);
        Assert.Single(sent.Webhooks);
        string record = " ticket [\"" + ticket.Id + "\"] by the-host through ";
        Assert.Equal(
            [
                "Created"
                    + record
                    + """start: [{"name":"State","new":"new"},{"name":"workflow.transition"},{"name":"workflow.version","new":1}]""",
                "Modified"
                    + record
                    + """place: [{"name":"State","old":"new","new":"closed"},{"name":"workflow.transition"},{"name":"workflow.version","new":1}]""",
            ],
            sent.Entries
        );
    }

    // Two tenants with a database each: what a move adds is beside its entity, and never in the other one.
    public static async Task A_context_of_another_tenant_is_refused(bool server)
    {
        var parts = new SendParts();
        await using var tenants = new SendTenants(parts, server);
        await tenants.CreateAsync();
        await using AsyncServiceScope request =
            tenants.Services.CreateAsyncScope();
        IWorkflowManagement management =
            request.ServiceProvider.GetRequiredService<IWorkflowManagement>();
        IWorkflows workflows =
            request.ServiceProvider.GetRequiredService<IWorkflows>();
        foreach (string tenant in new[] { "a", "b" })
        {
            await management.SeedAsync(
                "company:" + tenant,
                "ticket",
                null,
                System
                    .Text.Json.JsonDocument.Parse(Starting(Everything))
                    .RootElement,
                default
            );
        }
        await using SendDb first = tenants.Open(0);
        await using SendDb second = tenants.Open(1);

        var wrong = new Ticket { CompanyId = "b" };
        Whole(wrong);
        first.Add(wrong);
        Assert.Equal(
            WorkflowErrors.WrongStore,
            await CodeAsync(() =>
                workflows.StartAsync(first, wrong, Anna, default)
            )
        );
        Assert.Same(wrong, Assert.Single(first.ChangeTracker.Entries()).Entity);
        first.ChangeTracker.Clear();

        var right = new Ticket { CompanyId = "b" };
        Whole(right);
        second.Add(right);
        await workflows.StartAsync(second, right, Anna, default);
        await workflows.SaveAsync(second, default);

        Assert.True((await Sent.ReadAsync(first)).IsEmpty);
        Sent sent = await Sent.ReadAsync(second);
        Assert.Single(sent.Notifications);
        Assert.Contains(
            "mailbox:b",
            Assert.Single(sent.Mails),
            StringComparison.Ordinal
        );
        Assert.StartsWith(
            "company:b ",
            Assert.Single(sent.Webhooks),
            StringComparison.Ordinal
        );
        // The partition was resolved from the values of the ticket.
        // That of the workflow from its scope.
        AuditEntryRecord[] entries = await second
            .Set<AuditEntryRecord>()
            .ToArrayAsync();
        Assert.Equal(2, entries.Length);
        Assert.All(entries, entry =>
            Assert.EndsWith("s1.c-b", entry.ChainId, StringComparison.Ordinal)
        );
    }

    private static string Starting(string effects) =>
        Definition()
            .Replace(
                "\"start\": { \"to\": \"new\" }",
                "\"start\": { \"to\": \"new\", \"then\": [" + effects + "] }",
                StringComparison.Ordinal
            );

    // Bruno has it, and Rita asked for it.
    private static void Whole(Ticket ticket)
    {
        ticket.AssigneeId = WorkflowFixture.Bruno;
        ticket.RequesterEmail = "rita@example.com";
        ticket.RequesterLocale = "it-CH";
    }

    // With the transition "go", which does these things.
    private static async Task<HelpdeskHost<SendDb>> StartAsync(
        SendParts parts,
        bool server,
        string effects
    )
    {
        HelpdeskHost<SendDb> host = await HelpdeskHost<SendDb>.CreateAsync(
            parts.Setup(server)
        );
        try
        {
            Assert.True(await host.SeedAsync(Definition(Go(effects))));
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    // A team of so many people, and of those named.
    private static async Task<Guid> TeamAsync(
        HelpdeskHost<SendDb> host,
        int people,
        params Guid[] named
    )
    {
        var team = Guid.NewGuid();
        await AddAsync(
            host,
            team,
            [
                .. Enumerable.Range(0, people).Select(_ => Guid.NewGuid()),
                .. named,
            ]
        );
        return team;
    }

    private static async Task AddAsync(
        HelpdeskHost<SendDb> host,
        Guid team,
        params Guid[] people
    )
    {
        await using SendDb db = host.Context();
        db.AddRange(
            people.Select(person => new TeamMember
            {
                TeamId = team,
                UserId = person,
            })
        );
        await db.SaveChangesAsync();
    }

    private static Task MoveAsync(HelpdeskHost<SendDb> host, Guid id) =>
        host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "go",
                Anna,
                null,
                default
            );
            await workflows.SaveAsync(db, default);
        });

    private static async Task<Sent> SentAsync(HelpdeskHost<SendDb> host)
    {
        await using SendDb db = host.Context();
        return await Sent.ReadAsync(db);
    }

    private static string Entry(Guid id, string authority, string payload) =>
        "Modified ticket [\""
        + id
        + "\"] by the-host through "
        + authority
        + ": "
        + payload;

    private static async Task AssertOnceAsync(HelpdeskHost<SendDb> host)
    {
        Sent sent = await SentAsync(host);
        Assert.Equal(
            (1, 1, 1, 1),
            (
                sent.Notifications.Length,
                sent.Mails.Length,
                sent.Webhooks.Length,
                sent.Entries.Length
            )
        );
    }

    private static async Task AssertBlockedAsync(
        IWorkflows workflows,
        SendDb db
    )
    {
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            workflows.SaveAsync(db, default)
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            db.SaveChangesAsync()
        );
        Assert.Throws<InvalidOperationException>(() => db.SaveChanges());
    }

    private static async Task<int> UnreadAsync(
        HelpdeskHost<SendDb> host,
        Guid person
    )
    {
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(
                [
                    new System.Security.Claims.Claim(
                        ClaimTypes.Name,
                        person.ToString()
                    ),
                ],
                "test"
            )
        );
        return (
            await scope
                .ServiceProvider.GetRequiredService<INotificationInbox>()
                .UnreadAsync(principal, Scope)
        ).Unread;
    }
}

// The recipients that the test which made it has skipped: others run at the same time.
internal sealed class Skipped : IDisposable
{
    private readonly AsyncLocal<bool> _mine = new() { Value = true };
    private readonly MeterListener _listener;

    public List<string> Lines { get; } = [];

    public Skipped()
    {
        _listener = new MeterListener
        {
            InstrumentPublished = (instrument, target) =>
            {
                if (instrument.Name == "tasselli.workflows.recipients.skipped")
                {
                    target.EnableMeasurementEvents(instrument);
                }
            },
        };
        _listener.SetMeasurementEventCallback<long>(
            (_, value, tags, _) =>
            {
                if (_mine.Value)
                {
                    Lines.Add(tags[0].Key + " " + tags[0].Value + " " + value);
                }
            }
        );
        _listener.Start();
    }

    public void Dispose() => _listener.Dispose();
}

// The databases of the tenants "a" and "b".
internal sealed class SendTenants : IAsyncDisposable, IAuditPartitionResolver
{
    private readonly bool _server;
    private readonly string[] _names;
    private readonly IHost _host;

    public IServiceProvider Services => _host.Services;

    public SendTenants(SendParts parts, bool server)
    {
        _server = server;
        _names =
        [
            .. Enumerable
                .Range(0, 2)
                .Select(_ =>
                    server
                        ? TestServer.NewDatabase("workflows")
                        : Path.Combine(
                            Path.GetTempPath(),
                            "tasselli-workflows-"
                                + Guid.NewGuid().ToString("N")
                                + ".db"
                        )
                ),
        ];
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging();
        services.AddSingleton<ITenantDatabaseRouter>(
            new FakeTenantRouter(0, 1)
            {
                Scope = scope => scope == "company:a" ? (short)0 : (short)1,
                IndexOf = db =>
                    ValueTask.FromResult<short?>(
                        (short)
                            Array.FindIndex(_names, name =>
                                db.Database.GetConnectionString()!
                                    .Contains(name, StringComparison.Ordinal)
                            )
                    ),
                Open = (database, _, _) =>
                    ValueTask.FromResult<DbContext>(Open(database.Index)),
            }
        );
        services.AddSingleton<IAuditPartitionResolver>(this);
        AddPermissions(services, new TestRoles());
        services.AddSingleton<IWorkflowRoles>(new TestRoles());
        services.AddTasselliWorkflows(workflows =>
            Declare(workflows, parts.Declare)
        );
        parts.Register<SendDb>(services);
        services.AddTasselliWorkflowStore<SendDb>();
        _host = builder.Build();
    }

    public SendDb Open(int index)
    {
        var options = new DbContextOptionsBuilder<SendDb>();
        if (_server)
        {
            TestServer.UseConnection(
                options,
                TestServer.ConnectionString(_names[index])
            );
        }
        else
        {
            options.UseSqlite(
                "Data Source=" + _names[index] + ";Pooling=False"
            );
        }
        options.AddInterceptors(
            Services.GetRequiredService<WorkflowSaveInterceptor>()
        );
        options.UseTasselliAuditTrail(Services);
        return new SendDb(options.Options);
    }

    public async Task CreateAsync()
    {
        for (int index = 0; index < _names.Length; index++)
        {
            await using SendDb db = Open(index);
            await db.Database.EnsureCreatedAsync();
        }
    }

    public ValueTask<string> ResolveAsync(
        AuditPartitionRequest request,
        CancellationToken cancellationToken
    )
    {
        string company =
            request.EntityType == "tasselli.workflow"
                ? ((string)request.Values!["Scope"]!)["company:".Length..]
                : (string)request.Values!["CompanyId"]!;
        return ValueTask.FromResult(
            AuditPartitions.Company(
                company == "a" ? (short)0 : (short)1,
                company
            )
        );
    }

    public async ValueTask DisposeAsync()
    {
        for (int index = 0; index < _names.Length; index++)
        {
            await using SendDb db = Open(index);
            await db.Database.EnsureDeletedAsync();
        }
        _host.Dispose();
    }
}
