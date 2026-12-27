using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Notifications;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;
using static Tasselli.Workflows.Tests.WorkflowScenarios;

namespace Tasselli.Workflows.Tests;

// What a kind offers, from what the host registered, and what stops a start.
public sealed class SendStartTests
{
    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(true, false, false, false)]
    [InlineData(false, true, false, false)]
    [InlineData(false, false, true, false)]
    [InlineData(false, false, false, true)]
    [InlineData(true, true, true, true)]
    public async Task A_kind_offers_what_the_host_can_send(
        bool notifications,
        bool mail,
        bool webhooks,
        bool audit
    )
    {
        var parts = new SendParts
        {
            Notifications = notifications,
            Mail = mail,
            Webhooks = webhooks,
            Audit = audit,
        };
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(parts.Setup(server: false));
        var effects = new (string Effect, bool Offered)[]
        {
            (
                SendScenarios.Notify("""{ "person": "assignee" }"""),
                notifications
            ),
            (SendScenarios.MailTo("customer", "Moved"), mail),
            ("""{ "webhook": "ticket.moved" }""", webhooks),
        };
        foreach ((string effect, bool offered) in effects)
        {
            string definition = Plain(Go(effect));
            if (offered)
            {
                Assert.True(
                    await host.SeedAsync(definition, "v" + effect.Length)
                );
                continue;
            }
            WorkflowException refused =
                await Assert.ThrowsAsync<WorkflowException>(() =>
                    host.SeedAsync(definition, "v" + effect.Length)
                );
            Assert.Contains(refused.Problems, problem =>
                problem.Code == WorkflowProblems.NotOffered
            );
        }

        // The moves work in each of these hosts.
        Assert.True(await host.SeedAsync(Plain(Go(""))));
        Guid id = await host.TicketAsync();
        await host.WorkAsync(async workflows =>
        {
            await using SendDb db = host.Context();
            Ticket ticket = await ReadAsync(db, id);
            await workflows.MoveAsync(db, ticket, "go", Anna, null, default);
            await workflows.SaveAsync(db, default);
        });
        Assert.Equal("waiting", (await host.StoredAsync(id)).State);
        await using SendDb read = host.Context();
        Assert.Equal(
            audit ? 1 : 0,
            (await Sent.ReadAsync(read)).Entries.Length
        );
    }

    // A stored version whose effect the host can no longer send is refused before anything changes.
    [Fact]
    public async Task A_writer_that_is_gone_breaks_the_move()
    {
        var parts = new SendParts { Webhooks = false };
        await using HelpdeskHost<SendDb> host =
            await HelpdeskHost<SendDb>.CreateAsync(parts.Setup(server: false));
        Assert.True(await host.SeedAsync(Plain(Go(""))));
        await host.PublishAsync(
            Plain(Go("""{ "webhook": "ticket.moved" }""")),
            2
        );
        Guid id = await host.TicketAsync();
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
            Assert.Equal("new", ticket.State);
        });
    }

    // Not registered, granted to another app only, and with the texts of a catalog.
    [Fact]
    public async Task A_start_needs_the_type_of_the_notifications()
    {
        foreach (
            Action<NotificationTypeRegistryBuilder> types in new Action<NotificationTypeRegistryBuilder>[]
            {
                types =>
                    types
                        .Add("helpdesk.other", type => type.PublisherTexts())
                        .Grant(SendParts.App, "helpdesk."),
                types =>
                    types
                        .Add(SendParts.Type, type => type.PublisherTexts())
                        .Grant("crm", "helpdesk."),
                types =>
                    types
                        .Add(SendParts.Type, type =>
                            type.Catalog("a", "b", "c")
                        )
                        .Grant(SendParts.App, "helpdesk."),
            }
        )
        {
            Assert.Contains(
                "needs the notification type 'helpdesk.workflow'",
                await StartErrorAsync(new SendParts { Types = types }),
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task A_start_needs_the_type_of_a_webhook() =>
        Assert.Contains(
            "needs the webhook type 'ticket.gone'",
            await StartErrorAsync(new SendParts(), ticket =>
                ticket.Webhook("ticket.gone", (_, _) => default)
            ),
            StringComparison.Ordinal
        );

    // The context of the other tests has none of these tables but the ones of the audit.
    [Theory]
    [InlineData("notifications", "ApplyTasselliNotifications")]
    [InlineData("mail", "MailOutboxConfiguration")]
    [InlineData("webhooks", "ApplyTasselliWebhooks")]
    public async Task A_start_needs_the_tables(string part, string mapping)
    {
        var parts = new SendParts
        {
            Notifications = part == "notifications",
            Mail = part == "mail",
            Webhooks = part == "webhooks",
        };
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await using HelpdeskHost<MainDb> host =
                    await HelpdeskHost<MainDb>.CreateAsync(
                        new HelpdeskSetup
                        {
                            Seed = false,
                            Before = parts.Register<MainDb>,
                            Ticket = parts.Declare,
                        }
                    );
            });
        Assert.Contains(mapping, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_start_needs_the_tables_of_the_audit()
    {
        var parts = new SendParts
        {
            Notifications = false,
            Mail = false,
            Webhooks = false,
        };
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await using HelpdeskHost<NoAuditDb> host =
                    await HelpdeskHost<NoAuditDb>.CreateAsync(
                        new HelpdeskSetup
                        {
                            Seed = false,
                            Before = parts.Register<NoAuditDb>,
                        }
                    );
            });
        Assert.Contains(
            "ApplyTasselliAuditTables",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void A_declaration_is_checked()
    {
        Refuse("Notifications", kind => kind.Notifications("a b", "app.x"));
        Refuse("Notifications", kind => kind.Notifications("app", ""));
        Refuse("Notifications", kind =>
            kind.Notifications("app", "app.x").Notifications("app", "app.y")
        );
        Refuse("Mail", kind => kind.Mail("", "x"));
        Refuse("Mail", kind => kind.Mail("app", "x").Mail("app", "y"));
        Refuse("Webhook", kind => kind.Webhook("a b", (_, _) => default));
        Refuse("Webhook", kind =>
            kind.Webhook("x", (_, _) => default).Webhook("x", (_, _) => default)
        );
    }

    private static string Plain(string more) =>
        Definition(more)
            .Replace(Mail("Closed: {subject}"), "", StringComparison.Ordinal);

    private static void Refuse(
        string message,
        Action<WorkflowKindBuilder<Ticket>> declare
    ) =>
        Assert.Contains(
            message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    new ServiceCollection().AddTasselliWorkflows(workflows =>
                        workflows.Kind<Ticket>("ticket", kind =>
                            declare(
                                kind.State(t => t.State).Scope(t => t.CompanyId)
                            )
                        )
                    )
                )
                .Message,
            StringComparison.Ordinal
        );

    private static async Task<string> StartErrorAsync(
        SendParts parts,
        Action<WorkflowKindBuilder<Ticket>>? more = null
    )
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                await using HelpdeskHost<SendDb> host =
                    await HelpdeskHost<SendDb>.CreateAsync(
                        new HelpdeskSetup
                        {
                            Seed = false,
                            Before = parts.Register<SendDb>,
                            Ticket = ticket =>
                            {
                                parts.Declare(ticket);
                                more?.Invoke(ticket);
                            },
                        }
                    );
            });
        return error.Message;
    }

    // The tables of the helpdesk without those of the audit.
    private sealed class NoAuditDb(DbContextOptions<NoAuditDb> options)
        : HelpdeskDb(options, new HelpdeskShape(Audit: false));
}
