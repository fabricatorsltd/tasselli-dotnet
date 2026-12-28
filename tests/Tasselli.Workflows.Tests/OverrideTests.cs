using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.OverrideScenarios;
using static Tasselli.Workflows.Tests.SendScenarios;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

public sealed class OverrideTests
{
    [Fact]
    public Task The_reason_is_only_in_the_audit_entry() =>
        OverrideScenarios.The_reason_is_only_in_the_audit_entry(server: false);

    [Fact]
    public Task A_reason_that_nobody_needs_is_not_kept() =>
        OverrideScenarios.A_reason_that_nobody_needs_is_not_kept(server: false);

    [Fact]
    public Task A_rollback_takes_the_reason_back() =>
        OverrideScenarios.A_rollback_takes_the_reason_back(server: false);

    [Fact]
    public Task Of_two_overrides_one_is_kept() =>
        OverrideScenarios.Of_two_overrides_one_is_kept(server: false);

    // The team is read from the database, and nothing but the override names it.
    [Fact]
    public async Task The_view_says_who_may_pass()
    {
        await using HelpdeskHost<SendDb> host = await StartAsync(
            new SendParts(),
            server: false
        );
        host.Roles.Held.Clear();
        var team = Guid.NewGuid();
        await using (SendDb db = host.Context())
        {
            db.Add(
                new TeamMember { TeamId = team, UserId = WorkflowFixture.Anna }
            );
            await db.SaveChangesAsync();
        }
        Guid id = await host.TicketAsync(change: ticket =>
            ticket.TeamId = team
        );

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            foreach (
                (
                    Kernel.Security.Authorization.PermissionActor actor,
                    bool may
                ) in new[] { (Anna, true), (Bruno, false) }
            )
            {
                WorkflowView view = await workflows.ViewAsync(
                    db,
                    ticket,
                    actor,
                    null,
                    default
                );
                JsonElement go = JsonSerializer
                    .SerializeToElement(view, JsonSerializerOptions.Web)
                    .GetProperty("transitions")
                    .EnumerateArray()
                    .Single(item =>
                        item.GetProperty("key").GetString() == "go"
                    );
                Assert.False(go.GetProperty("allowed").GetBoolean());
                Assert.Equal(may, go.GetProperty("canOverride").GetBoolean());
            }
            Assert.Equal(
                WorkflowErrors.ConditionNotMet,
                await CodeAsync(() =>
                    workflows.MoveAsync(
                        db,
                        ticket,
                        "go",
                        Bruno,
                        null,
                        Reason,
                        default
                    )
                )
            );
            // The call without a reason is the one of before.
            Assert.Equal(
                WorkflowErrors.ConditionNotMet,
                await CodeAsync(() =>
                    workflows.MoveAsync(db, ticket, "go", Anna, null, default)
                )
            );
            Assert.Equal(EntityState.Unchanged, db.Entry(ticket).State);
        });
        Assert.Equal("waiting", (await MoveAsync(host, id, Reason)).To);
    }

    // No actor for the entry, and a trail that records nothing: a move without the override passes the second one.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_reason_that_cannot_be_kept_refuses_the_move(bool actor)
    {
        var parts = new SendParts();
        await using HelpdeskHost<SendDb> host = await StartAsync(
            parts,
            server: false
        );
        Guid id = await host.TicketAsync(change: Whole);
        Guid met = await host.TicketAsync(change: ticket =>
        {
            ticket.Resolution = "Done";
            ticket.Priority = TicketPriority.High;
        });
        if (actor)
        {
            parts.Captures = false;
        }
        else
        {
            parts.Actor = null;
        }

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            Exception? error = await Record.ExceptionAsync(() =>
                workflows.MoveAsync(
                    db,
                    ticket,
                    "go",
                    Anna,
                    null,
                    Reason,
                    default
                )
            );
            Assert.Equal(
                actor ? WorkflowErrors.Broken : AuditErrorCodes.ActorMissing,
                actor
                    ? Assert.IsType<WorkflowException>(error).Code
                    : Assert.IsType<AuditException>(error).Code
            );
            Assert.DoesNotContain(
                Reason,
                error!.ToString(),
                StringComparison.Ordinal
            );
            await AssertBlockedAsync(workflows, db);
        });

        Assert.True((await SentAsync(host)).IsEmpty);
        Assert.Equal("new", (await host.StoredAsync(id)).State);
        if (actor)
        {
            await MoveAsync(host, met, Reason);
            Assert.Equal("waiting", (await host.StoredAsync(met)).State);
        }
    }

    // The database makes the key of a parcel, and that of a crate can be empty.
    [Theory]
    [InlineData(
        "parcel",
        """{"name":"State","capture":"excluded"},{"name":"workflow.override","capture":"excluded"},{"name":"workflow.override-authority","new":"everyone"},{"name":"workflow.reason","capture":"protected","new":"\u0022Unmistakable reason\u0022"},{"name":"workflow.transition","capture":"excluded"},{"name":"workflow.version","new":1}"""
    )]
    [InlineData(
        "crate",
        """{"name":"State","capture":"protected","old":"\u0022new\u0022","new":"\u0022waiting\u0022"},{"name":"workflow.override","capture":"protected","new":"[\u0022$.transitions[0].when.all[0]\u0022]"},{"name":"workflow.override-authority","new":"everyone"},{"name":"workflow.reason","capture":"protected","new":"\u0022Unmistakable reason\u0022"},{"name":"workflow.transition","capture":"protected","new":"\u0022go\u0022"},{"name":"workflow.version","new":1}"""
    )]
    public async Task A_state_that_is_not_plain_encrypts_the_reason(
        string kind,
        string payload
    )
    {
        await using HelpdeskHost<SendDb> host = await StartAsync(
            new SendParts(),
            server: false
        );
        Assert.True(await host.SeedAsync(Hidden(kind), kind: kind));

        await PassAsync(
            host,
            kind == "parcel" ? new Parcel() : new Crate { Code = "c1" }
        );

        Assert.EndsWith(
            " through everyone: [" + payload + "]",
            Assert.Single((await SentAsync(host)).Entries, entry =>
                entry.Contains("workflow.override", StringComparison.Ordinal)
            ),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task An_entity_without_a_key_refuses_the_reason()
    {
        await using HelpdeskHost<SendDb> host = await StartAsync(
            new SendParts(),
            server: false
        );
        Assert.True(await host.SeedAsync(Hidden("crate"), kind: "crate"));

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            foreach (
                (string code, bool may) in new[] { ("", false), ("c1", true) }
            )
            {
                var crate = new Crate { Code = code };
                db.Add(crate);
                await workflows.PlaceAsync(db, crate, "new", Anna, default);
                await workflows.SaveAsync(db, default);
                WorkflowView view = await workflows.ViewAsync(
                    db,
                    crate,
                    Anna,
                    null,
                    default
                );
                Assert.Equal(may, Assert.Single(view.Transitions).CanOverride);
                if (!may)
                {
                    Assert.Equal(
                        WorkflowErrors.ConditionNotMet,
                        await CodeAsync(() =>
                            workflows.MoveAsync(
                                db,
                                crate,
                                "go",
                                Anna,
                                null,
                                Reason,
                                default
                            )
                        )
                    );
                }
                // Nothing was changed, and the context goes on.
                Assert.Equal(EntityState.Unchanged, db.Entry(crate).State);
            }
        });
    }

    // Without a protector the reason of a hidden state would be lost or exposed.
    [Theory]
    [InlineData(true, true, true, true)]
    [InlineData(true, false, true, false)]
    [InlineData(false, true, false, false)]
    public async Task A_kind_offers_the_override_where_a_reason_is_kept(
        bool audit,
        bool protector,
        bool ticket,
        bool hidden
    )
    {
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(
                new SendParts
                {
                    Audit = audit,
                    Protector = protector,
                    // Its secrets need one.
                    Webhooks = protector,
                }.Setup(server: false)
            );

        foreach (
            (string kind, bool offered) in new[]
            {
                ("ticket", ticket),
                ("parcel", hidden),
                ("crate", hidden),
            }
        )
        {
            Assert.Equal(
                offered,
                (
                    await host.WithManagementAsync(management =>
                        management.KindAsync(Scope, kind, null, default)
                    )
                ).Overrides
            );
        }
    }

    // A seed, a publication and both in a transaction of the caller. The draft is saved, and says why.
    [Fact]
    public async Task Without_the_audit_trail_nothing_is_published()
    {
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(
                new SendParts { Audit = false }.Setup(server: false)
            );
        using var definition = JsonDocument.Parse(Passable());
        JsonElement drawn = definition.RootElement;
        static async Task RefusedAsync(Func<Task> work) =>
            Assert.Equal(
                (WorkflowProblems.AuditRequired, "$.transitions[4].override"),
                Assert.Single(
                    (
                        await Assert.ThrowsAsync<WorkflowException>(work)
                    ).Problems.Select(problem => (problem.Code, problem.Path))
                )
            );

        await RefusedAsync(() => host.SeedAsync(Passable()));
        Assert.True(await host.SeedAsync(Definition(Go(""))));
        Guid id = Assert
            .Single(
                await host.WithManagementAsync(management =>
                    management.ListAsync(Scope, default)
                )
            )
            .Id;
        WorkflowDetail saved = await host.WithManagementAsync(management =>
            management.SaveDraftAsync(Scope, id, 0, drawn, default)
        );
        Assert.Equal(
            WorkflowProblems.AuditRequired,
            Assert.Single(saved.Draft!.Problems).Code
        );
        await RefusedAsync(() =>
            host.WithManagementAsync(management =>
                management.PublishAsync(Scope, id, 1, default)
            )
        );
        await using AsyncServiceScope scope = host.Services.CreateAsyncScope();
        IWorkflowWriter writer =
            scope.ServiceProvider.GetRequiredService<IWorkflowWriter>();
        await using SendDb db = host.Context();
        await using IDbContextTransaction transaction =
            await db.Database.BeginTransactionAsync();
        await RefusedAsync(() =>
            writer.PublishAsync(db, Scope, id, 1, default)
        );
        await RefusedAsync(() =>
            writer.SeedAsync(db, Scope, "ticket", "bug", drawn, default)
        );
        Assert.Equal(1, await db.Set<WorkflowVersionRecord>().CountAsync());
    }

    // The version is in force, published before the audit trail was taken away.
    [Fact]
    public async Task Without_the_audit_trail_a_published_override_does_nothing()
    {
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(
                new SendParts { Audit = false }.Setup(server: false)
            );
        Assert.True(await host.SeedAsync(Definition(Go(""))));
        await host.PublishAsync(Passable(), 2);
        host.Roles.Held.Add((Anna.Subject, "lead"));
        Guid id = await host.TicketAsync();
        Guid met = await host.TicketAsync(change: ticket =>
        {
            ticket.Resolution = "Done";
            ticket.Priority = TicketPriority.High;
        });

        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Assert.DoesNotContain(
                (
                    await workflows.ViewAsync(
                        db,
                        await ReadAsync(db, id),
                        Anna,
                        null,
                        default
                    )
                ).Transitions,
                transition => transition.CanOverride
            );
        });
        Assert.Equal(
            WorkflowErrors.ConditionNotMet,
            await CodeAsync(() => MoveAsync(host, id, Reason))
        );
        Assert.Null((await MoveAsync(host, met, Reason)).OverrideReason);
    }

    // The condition is never met.
    private static string Hidden(string kind) =>
        Simple.Replace(
            "\"who\": [{ \"everyone\": true }]",
            "\"who\": [{ \"everyone\": true }], \"override\": { \"who\": [{ \"everyone\": true }] }, \"when\": { \"all\": ["
                + (
                    kind == "parcel"
                        ? """{ "field": "number", "is": "less", "value": 0 }"""
                        : """{ "field": "code", "is": "equal", "value": "none" }"""
                )
                + "] }",
            StringComparison.Ordinal
        );

    private static Task PassAsync(HelpdeskHost<SendDb> host, object entity) =>
        host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            // The key that the database makes is known in a transaction only.
            await using IDbContextTransaction transaction =
                await db.Database.BeginTransactionAsync();
            db.Add(entity);
            await workflows.PlaceAsync(db, entity, "new", Anna, default);
            await workflows.SaveAsync(db, default);
            await workflows.MoveAsync(
                db,
                entity,
                "go",
                Anna,
                null,
                Reason,
                default
            );
            await workflows.SaveAsync(db, default);
            await transaction.CommitAsync();
        });
}
