using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.SendScenarios;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

// Conditions that a person passes with a reason, on SQLite and again on the test server.
internal static class OverrideScenarios
{
    public const string Reason = "Unmistakable reason";

    private const string Effects = """
        { "notify": { "to": [{ "person": "assignee" }], "title": { "en": "{subject}" }, "text": { "en": "{move.from} {move.to}" } } },
        { "mail": { "to": "customer", "title": { "en": "{subject}" }, "text": { "en": "{move.from} {move.to}" } } },
        { "webhook": "ticket.moved" },
        { "action": "script" }
        """;

    // Its place among the transitions is 4.
    public static string Passable(string effects = "") =>
        Definition(
            Go(
                effects,
                when: """
                "when": { "all": [{ "field": "resolution", "is": "not-empty" }, { "any": [{ "field": "priority", "is": "one-of", "value": ["High"] }] }] },
                "override": { "who": [{ "role": "lead" }, { "person": "team" }] },
                """
            )
        );

    public static async Task<HelpdeskHost<SendDb>> StartAsync(
        SendParts parts,
        bool server
    )
    {
        HelpdeskHost<SendDb> host = await HelpdeskHost<SendDb>.CreateAsync(
            parts.Setup(server)
        );
        try
        {
            Assert.True(await host.SeedAsync(Passable(Effects)));
            host.Roles.Held.Add((Anna.Subject, "lead"));
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    public static async Task The_reason_is_only_in_the_audit_entry(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(parts, server);
        Guid id = await host.TicketAsync(change: Whole);

        WorkflowMove move = await MoveAsync(host, id, "  " + Reason + "\n");

        Assert.Equal(Reason, move.OverrideReason);
        Assert.Equal("everyone", move.Authority);
        Assert.Equal(
            [
                new("$.transitions[4].when.all[0]", "resolution", "not-empty"),
                new("$.transitions[4].when.all[1]", null, null),
            ],
            move.Unmet
        );
        Assert.Same(move, parts.Seen);
        Sent sent = await SentAsync(host);
        Assert.Equal(
            [
                Entry(
                    id,
                    "everyone",
                    Sent.Move("new", "waiting", "go")
                        .Replace(
                            """{"name":"workflow.transition",""",
                            """{"name":"workflow.override","new":["$.transitions[4].when.all[0]","$.transitions[4].when.all[1]"]},{"name":"workflow.override-authority","new":"role:lead"},{"name":"workflow.reason","new":"Unmistakable reason"},{"name":"workflow.transition",""",
                            StringComparison.Ordinal
                        )
                ),
            ],
            sent.Entries
        );
        Assert.Single(sent.Notifications);
        Assert.Single(sent.Mails);
        Assert.Single(sent.Webhooks);
        Assert.DoesNotContain(
            sent.Notifications.Concat(sent.Mails)
                .Concat(sent.Webhooks)
                .Concat(host.Logs.Lines)
                .Append(move.ToString()),
            text => text.Contains(Reason, StringComparison.Ordinal)
        );
    }

    // The conditions are met: the reason is nowhere, and the entry is that of any move.
    public static async Task A_reason_that_nobody_needs_is_not_kept(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(parts, server);
        Guid id = await host.TicketAsync(change: ticket =>
        {
            Whole(ticket);
            ticket.Resolution = "Done";
            ticket.Priority = TicketPriority.High;
        });

        WorkflowMove move = await MoveAsync(host, id, Reason);

        Assert.Null(move.OverrideReason);
        Assert.Empty(move.Unmet);
        Assert.Equal(
            [Entry(id, "everyone", Sent.Move("new", "waiting", "go"))],
            (await SentAsync(host)).Entries
        );
    }

    public static async Task A_rollback_takes_the_reason_back(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(parts, server);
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
                Reason,
                default
            );
            await workflows.SaveAsync(db, default);
            Assert.Contains(
                Reason,
                Assert.Single((await Sent.ReadAsync(db)).Entries),
                StringComparison.Ordinal
            );
            await transaction.RollbackAsync();
        });

        Assert.True((await SentAsync(host)).IsEmpty);
        Assert.Equal("new", (await host.StoredAsync(id)).State);
    }

    // Two people pass at once: one entry, with the reason of the one who saved first.
    public static async Task Of_two_overrides_one_is_kept(bool server)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(parts, server);
        Guid id = await host.TicketAsync(change: Whole);

        await host.WorkAsync(async workflows =>
        {
            await using SendDb first = host.Context();
            await using SendDb second = host.Context();
            foreach (
                (SendDb db, string reason) in new[]
                {
                    (first, "one"),
                    (second, "two"),
                }
            )
            {
                await workflows.MoveAsync(
                    db,
                    await ReadAsync(db, id),
                    "go",
                    Anna,
                    null,
                    reason,
                    default
                );
            }
            await workflows.SaveAsync(first, default);
            Assert.Equal(
                WorkflowErrors.Changed,
                await CodeAsync(() => workflows.SaveAsync(second, default))
            );
        });

        Assert.Contains(
            "\"new\":\"one\"",
            Assert.Single((await SentAsync(host)).Entries),
            StringComparison.Ordinal
        );
    }

    public static async Task<WorkflowMove> MoveAsync(
        HelpdeskHost<SendDb> host,
        Guid id,
        string? reason
    )
    {
        WorkflowMove? move = null;
        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            move = await workflows.MoveAsync(
                db,
                await ReadAsync(db, id),
                "go",
                Anna,
                null,
                reason,
                default
            );
            await workflows.SaveAsync(db, default);
        });
        return move!;
    }

    public static void Whole(Ticket ticket)
    {
        ticket.AssigneeId = WorkflowFixture.Bruno;
        ticket.RequesterEmail = "rita@example.com";
    }
}
