# Let administrators draw your workflows

A helpdesk or a project tool built on Tasselli can let an administrator draw the
states of a ticket or a task while the application runs, and the transitions
between them: who may make each one, what must be true of the entity and what
happens next. Tasselli stores and versions the drawing, decides every transition
on the server, and adds the new state, the notifications, the mails and the
webhooks to your `DbContext`, so that they commit together.

Three packages hold it: `Tasselli.Workflows` (definitions, validation,
conditions and the management contract),
`Tasselli.Workflows.EntityFrameworkCore` (kinds, moves and two tables) and
`Tasselli.Workflows.AspNetCore` (the routes of an editor). A host that does not
register them sees no change: no service, no table and no route. There is no
background work.

This is about the state of one entity, as in an issue tracker. It is not an
engine for long processes with timers and parallel branches.

## What still needs a release

| Drawn at run time, no release | Declared in code, needs a release |
| --- | --- |
| States, their names, order and category | Which entity has a workflow, and which property holds the state |
| Transitions, who may make them, conditions, messages | Which properties a workflow may read |
| Who is told what, and the text | Actions, triggers, marks and permissions |
| Conditions on the custom fields of a customer | Where custom fields, roles and variants come from |

A release is also needed to set or assign a field as part of a transition (an
action does it), to ask for values in a form of the transition, to make
something happen after a time without a job of yours, to compare two fields
with each other, and to name in a text the person who made the move.

## Terms

- **Kind:** a type of entity with a state, such as `ticket`, declared in code.
- **Workflow:** the states and transitions of a kind, for one scope and one
  variant.
- **Scope:** the tenant. 1 to 200 ASCII letters, digits, `.`, `_`, `:`, `/` or
  `-`; scopes under `tasselli:` are refused.
- **Variant:** a subtype inside a kind, such as "incident", that can have a
  workflow of its own.
- **Transition:** a named step from one or more states to another. A person
  sees a button.
- **Move:** one transition made on one entity.
- **Trigger:** something your code reports, such as "the customer answered".
- **Action:** code of yours that a transition runs.

## What you decide

Tasselli cannot decide these for you:

- **Who may open an entity.** Load it with your own tenant and access rule
  before you call `IWorkflows`.
- **Who may draw**, through `IWorkflowAccess`. Whoever draws decides who can
  change the state of every entity of that kind in the scope: give the right as
  you give the management of users.
- **What a workflow may read.** Whoever draws can learn every declared field,
  for example by watching where a button appears.
- **Who may assign.** With `{ "person": "assignee" }` in `who`, whoever may set
  the assignee also decides who may close. Check that the assignee belongs to
  the tenant.
- **Who may call `PlaceAsync`**, which sets a state without any rule.
- **Which address is confirmed.** Return null from `Address` until it is, or
  anyone who opens a ticket with the address of another person makes your
  application write to it.
- **What publishing asks for**, such as a second factor.
- **The first workflow of each tenant**, and the state of the rows you already
  have (see [upgrade notes](/tasselli-dotnet/0.40.0/en/workflows#upgrade-notes)).

Keep text that outsiders write, such as the subject of their ticket, out of the
titles if you can: a mail program makes a link in it clickable.

## A complete example

A small helpdesk on SQLite. A ticket starts as "new"; its assignee, or an agent
with the permission to close, can close it once it has a resolution; closing
tells the assignee, writes to the requester, publishes a webhook and stops the
timers; a customer answer reopens it. The code is compiled and run by the tests
of Tasselli.

Reference `Tasselli.Workflows.EntityFrameworkCore` and
`Tasselli.Workflows.AspNetCore`. The example also uses
`Tasselli.Authentication.AspNetCore` (the step-up),
`Tasselli.Security.DataProtection` (keys),
`Tasselli.Templating.Scriban` (mail templates) and
`Microsoft.EntityFrameworkCore.Sqlite`.

```csharp
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Localization;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Mailing;
using Tasselli.Infrastructure.Notifications;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Security.Authorization;
using Tasselli.Security.DataProtection;
using Tasselli.Templating.Scriban;
using Tasselli.Tenancy;
using Tasselli.Webhooks;
using Tasselli.Webhooks.EntityFrameworkCore;
using Tasselli.Workflows;
using Tasselli.Workflows.AspNetCore;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Helpdesk;
```

### The entity and the context

The state is a text column that holds the key of a state, not an enum.
`ApplyTasselliWorkflows` maps the two tables and `HasWorkflowState` the state.
The other calls map what a transition of this example writes.

```csharp
internal enum TicketPriority
{
    Normal = 0,
    Urgent = 1,
}

internal sealed class Ticket
{
    public Guid Id { get; set; } = Guid.CreateVersion7();
    public string CompanyId { get; set; } = "";

    // The key of a state, such as "new". Not an enum.
    public string State { get; set; } = "";
    public DateTimeOffset? StateSince { get; set; }

    public string Subject { get; set; } = "";
    public string? Resolution { get; set; }
    public TicketPriority Priority { get; set; }
    public Guid? AssigneeId { get; set; }

    // Null until the address is confirmed.
    public string? RequesterEmail { get; set; }
    public string? RequesterLocale { get; set; }
    public bool TimerRunning { get; set; }
}

internal sealed class Agent
{
    public Guid Id { get; set; }
    public string CompanyId { get; set; } = "";
    public bool MayClose { get; set; }
}

internal sealed class HelpdeskDb(DbContextOptions<HelpdeskDb> options)
    : DbContext(options)
{
    public DbSet<Ticket> Tickets => Set<Ticket>();

    public DbSet<Agent> Agents => Set<Agent>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.ApplyTasselliWorkflows();
        modelBuilder.Entity<Ticket>().HasWorkflowState(t => t.State);

        // The tables of what a transition sends and records.
        modelBuilder
            .ApplyTasselliNotifications()
            .ApplyConfiguration(new MailOutboxConfiguration())
            .ApplyConfiguration(new MailTemplateConfiguration())
            .ApplyTasselliWebhooks()
            .ApplyTasselliAuditTables();
    }
}
```

### What your code answers

An action changes what the context tracks and never saves. `IWorkflowAccess`
says who may draw. The permission authorizer, the audit actor, the translation
catalog and the inbox port are what [authorization](/tasselli-dotnet/0.40.0/en/authorization), the
[audit trail](/tasselli-dotnet/0.40.0/en/audit-trail) and [notifications](/tasselli-dotnet/0.40.0/en/notifications) ask of any
host; an application that uses them already has them.

```csharp
// An action: what only code can do.
internal sealed class StopTimers : IWorkflowAction<Ticket>
{
    public Task RunAsync(
        WorkflowActionContext<Ticket> context,
        CancellationToken cancellationToken
    )
    {
        // It changes what the context tracks. It does not save.
        context.Entity.TimerRunning = false;
        return Task.CompletedTask;
    }
}

// Who may draw the workflows of a company.
internal sealed class HelpdeskWorkflowAccess : IWorkflowAccess
{
    public ValueTask<bool> CanManageAsync(
        ClaimsPrincipal caller,
        string scope,
        string kind,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            caller.IsInRole("admin") && scope == "company:" + caller.Company()
        );
}

// Who has the permissions that a transition may ask for.
internal sealed class HelpdeskPermissions(
    IDbContextFactory<HelpdeskDb> databases
) : IPermissionAuthorizer
{
    public async Task<bool> IsGrantedAsync(
        PermissionRequest request,
        CancellationToken cancellationToken = default
    )
    {
        if (
            request.Actor.Kind != PermissionActorKind.Human
            || !Guid.TryParse(request.Actor.Subject, out Guid id)
        )
        {
            return false;
        }
        await using HelpdeskDb db = await databases.CreateDbContextAsync(
            cancellationToken
        );
        return await db.Agents.AnyAsync(
            agent =>
                agent.Id == id
                && "company:" + agent.CompanyId == request.Resource!.Scope
                && agent.MayClose,
            cancellationToken
        );
    }
}

// Who acts, for the audit trail: the person of the request.
internal sealed class HelpdeskAuditActor(IHttpContextAccessor http)
    : IAuditActorSource
{
    public ValueTask<AuditActor?> GetCurrentAsync(
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<AuditActor?>(
            http.HttpContext?.User.FindFirstValue(ClaimTypes.NameIdentifier)
                is { } id
                ? new AuditActor("helpdesk:" + id, AuditActorKind.User)
                : null
        );
}

// Notifications ask for a catalog. The texts of a workflow come from its definition, so this one is empty.
internal sealed class HelpdeskCatalogs : ITranslationCatalogSource
{
    public Task<TranslationCatalogSnapshot?> ReadAsync(
        TranslationCatalogScope scope,
        string locale,
        CancellationToken cancellationToken
    ) => Task.FromResult<TranslationCatalogSnapshot?>(null);
}

// Who reads which inbox. A host that has notifications already has this.
internal sealed class HelpdeskInbox(IDbContextFactory<HelpdeskDb> databases)
    : IInboxAccess
{
    public ValueTask<InboxReader?> ResolveReaderAsync(
        ClaimsPrincipal principal,
        string scope,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult(
            scope == "company:" + principal.Company()
            && Guid.TryParse(principal.Actor().Subject, out Guid id)
                ? new InboxReader(new("helpdesk", id), [], null)
                : null
        );

    // The example notifies persons only, so it has no groups.
    public ValueTask<InboxGroupPage> ExpandAsync(
        string scope,
        string group,
        string? cursor,
        int limit,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(new InboxGroupPage([], null));

    public ValueTask<IReadOnlySet<string>> GroupLocalesAsync(
        string scope,
        string group,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<IReadOnlySet<string>>(new HashSet<string>());

    public async ValueTask<IReadOnlySet<AuthenticationSubject>> VisibleToAsync(
        string scope,
        InboxAudience audience,
        DateTimeOffset createdAt,
        IReadOnlyCollection<AuthenticationSubject> subjects,
        CancellationToken cancellationToken
    )
    {
        await using HelpdeskDb db = await databases.CreateDbContextAsync(
            cancellationToken
        );
        Guid[] ids = [.. subjects.Select(subject => subject.UserId)];
        List<Guid> agents = await db
            .Agents.Where(agent =>
                "company:" + agent.CompanyId == scope && ids.Contains(agent.Id)
            )
            .Select(agent => agent.Id)
            .ToListAsync(cancellationToken);
        return subjects
            .Where(subject => agents.Contains(subject.UserId))
            .ToHashSet();
    }

    // Here every agent of the company sees every ticket and every type.
    public ValueTask<IReadOnlySet<int>> VisibleItemsAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyList<(InboxAudience Audience, DateTimeOffset CreatedAt)> items,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<IReadOnlySet<int>>(
            Enumerable.Range(0, items.Count).ToHashSet()
        );

    public ValueTask<IReadOnlySet<string>> VisibleTypesAsync(
        AuthenticationSubject subject,
        string scope,
        IReadOnlyCollection<string> types,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult<IReadOnlySet<string>>(types.ToHashSet());

    public ValueTask<IReadOnlyList<InboxScopeChoice>> ScopesAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    ) =>
        ValueTask.FromResult<IReadOnlyList<InboxScopeChoice>>([
            new("company:" + principal.Company(), principal.Company()),
        ]);
}

// How the example reads its caller. Yours reads your session.
internal static class Caller
{
    public static string Company(this ClaimsPrincipal user) =>
        user.FindFirstValue("company") is { Length: > 0 } company
            ? company
            : throw new InvalidOperationException(
                "The caller belongs to no company."
            );

    public static PermissionActor Actor(this ClaimsPrincipal user) =>
        new(
            "helpdesk",
            user.FindFirstValue(ClaimTypes.NameIdentifier) ?? "",
            PermissionActorKind.Human
        );
}

internal sealed record NewTicket(string Subject, Guid? AssigneeId);

internal sealed record MoveTicket(
    string Transition,
    string? Resolution,
    string? Reason
);

internal sealed record RenameTicket(string Subject);
```

### The host

`HelpdeskApp` registers everything, maps the routes of the tickets and of the
editor, and seeds the first workflow of a company.

```csharp
internal static class HelpdeskApp
{
    private const string Definition = """
        {
          "languages": ["en", "it"],
          "start": { "to": "new" },
          "states": [
            { "key": "new", "label": { "en": "New", "it": "Nuovo" }, "category": "to-do" },
            { "key": "waiting", "label": { "en": "Waiting", "it": "In attesa" }, "category": "in-progress" },
            { "key": "closed", "label": { "en": "Closed", "it": "Chiuso" }, "category": "done" }
          ],
          "transitions": [
            {
              "key": "wait", "from": ["new"], "to": "waiting",
              "label": { "en": "Wait for the customer", "it": "Attendi il cliente" },
              "who": [{ "everyone": true }]
            },
            {
              "key": "close", "from": ["new", "waiting"], "to": "closed",
              "label": { "en": "Close", "it": "Chiudi" },
              "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
              "when": { "all": [{ "field": "resolution", "is": "not-empty" }] },
              "message": { "en": "Write a resolution first.", "it": "Scrivi prima una soluzione." },
              "then": [
                { "notify": {
                  "to": [{ "person": "assignee" }],
                  "title": { "en": "Closed: {subject}", "it": "Chiuso: {subject}" },
                  "text": { "en": "{move.from} to {move.to}.", "it": "Da {move.from} a {move.to}." } } },
                { "mail": {
                  "to": "requester",
                  "title": { "en": "Closed: {subject}", "it": "Chiuso: {subject}" },
                  "text": { "en": "We closed your request. {resolution}", "it": "Abbiamo chiuso la tua richiesta. {resolution}" } } },
                { "webhook": "ticket.closed" },
                { "action": "stop-timers" }
              ]
            },
            {
              "key": "reopen", "from": ["waiting", "closed"], "to": "new",
              "label": { "en": "Reopen", "it": "Riapri" },
              "who": [{ "person": "assignee" }],
              "trigger": "customer-answered"
            }
          ]
        }
        """;

    // Call it after you registered your authentication.
    public static WebApplication Build(
        WebApplicationBuilder builder,
        string connectionString
    )
    {
        IServiceCollection services = builder.Services;
        services.AddDbContextFactory<HelpdeskDb>(options =>
            options.UseSqlite(connectionString)
        );
        services.AddTasselliSingleTenantDatabase<HelpdeskDb>();

        // Permissions that a transition may ask for.
        services.AddTasselliAuthorization(
            new PermissionDefinition(
                "helpdesk.tickets.close",
                "helpdesk",
                "Close tickets"
            )
        );
        services.AddScoped<IPermissionAuthorizer, HelpdeskPermissions>();

        // Notifications, mail, webhooks and the audit trail: leave out what you do not use.
        services
            .AddTasselliDataProtection(builder.Environment, options =>
            {
                options.ApplicationName = "helpdesk";
                // In production give a certificate instead.
                options.AllowUnencryptedKeysInDevelopment = true;
            })
            .PersistKeysToFileSystem(
                new DirectoryInfo(builder.Configuration["KeysPath"]!)
            );
        services.AddSingleton<ITranslationCatalogSource, HelpdeskCatalogs>();
        services.AddSingleton<IInboxAccess, HelpdeskInbox>();
        services.AddTasselliNotificationTypes(types =>
            types
                .Add("helpdesk.ticket.moved", type => type.PublisherTexts())
                .Grant("helpdesk", "helpdesk.")
        );
        services.AddTasselliNotifications<HelpdeskDb>(options =>
            options.Locales = ["en", "it"]
        );
        services.AddTasselliMailTemplates(options =>
        {
            options.Locales.Add("en");
            options.Locales.Add("it");
            options.DefaultLocale = "en";
        });
        services.AddTasselliMailTemplateStore<HelpdeskDb>();
        services.AddTasselliMailOutbox<HelpdeskDb>(options =>
            options.MessageIdDomain = "helpdesk.example"
        );
        services.AddTasselliWebhooks(types =>
            types.Type("ticket.closed", type =>
                type.Describe("A ticket was closed.")
            )
        );
        services.AddTasselliWebhookStore<HelpdeskDb>();
        services.AddHttpContextAccessor();
        services.AddSingleton<IAuditActorSource, HelpdeskAuditActor>();
        services.AddTasselliAuditTrail<HelpdeskDb>();

        // The workflows.
        services.AddTasselliWorkflows(
            workflows =>
                workflows.Kind<Ticket>("ticket", ticket =>
                    ticket
                        .State(t => t.State)
                        .Scope(t => "company:" + t.CompanyId)
                        .Since(t => t.StateSince)
                        .Link(t => $"/tickets/{t.Id}")
                        .Field("subject", t => t.Subject)
                        .Field("resolution", t => t.Resolution)
                        .Field("priority", t => t.Priority)
                        .Person("assignee", t =>
                            t.AssigneeId is { } id
                                ? new AuthenticationSubject("helpdesk", id)
                                : null
                        )
                        .Address(
                            "requester",
                            t => t.RequesterEmail,
                            t => t.RequesterLocale
                        )
                        .Permission("helpdesk.tickets.close")
                        .Trigger("customer-answered", "The customer answered")
                        .Action<StopTimers>(
                            "stop-timers",
                            "Stop the running timers",
                            action => action.Unrestricted()
                        )
                        .Notifications("helpdesk", "helpdesk.ticket.moved")
                        .Mail("helpdesk", "ticket-workflow")
                        .Webhook(
                            "ticket.closed",
                            (t, move) =>
                                JsonSerializer.SerializeToElement(
                                    new { ticketId = t.Id, state = move.To }
                                ),
                            t =>
                                t.AssigneeId is { } id
                                    ? [new("helpdesk", id)]
                                    : []
                        )
                ),
            options =>
            {
                options.Languages.Add("en");
                options.Languages.Add("it");
            }
        );
        services.AddTasselliWorkflowStore<HelpdeskDb>();
        services.AddScoped<IWorkflowAccess, HelpdeskWorkflowAccess>();

        services
            .AddAuthorizationBuilder()
            .AddPolicy("workflow-editors", policy =>
                policy.RequireRole("admin")
            );
        services.AddRateLimiter(options =>
            options.AddFixedWindowLimiter("api", limiter =>
            {
                limiter.PermitLimit = 100;
                limiter.Window = TimeSpan.FromMinutes(1);
            })
        );

        WebApplication app = builder.Build();
        app.UseTasselliExceptionHandler();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseRateLimiter();
        MapTickets(app);

        WorkflowRoutes routes = app.MapTasselliWorkflows(
            "/api/workflow-editor",
            "workflow-editors",
            "api"
        );
        // Publishing changes the rules of everyone: ask for a recent second factor. This needs Tasselli sessions.
        routes.Publish.RequireTasselliAssurance(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(10)
        );
        return app;
    }

    // The first workflow of a company. Call it when you create the company.
    public static async Task SeedAsync(
        IServiceProvider services,
        string companyId,
        CancellationToken cancellationToken
    )
    {
        using var definition = JsonDocument.Parse(Definition);
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        // No person makes this: the audit trail needs to be told who does.
        using IDisposable actor = scope
            .ServiceProvider.GetRequiredService<IAuditScope>()
            .RunAs(new AuditActor("job:onboarding", AuditActorKind.Service));
        await scope
            .ServiceProvider.GetRequiredService<IWorkflowManagement>()
            .SeedAsync(
                "company:" + companyId,
                "ticket",
                null,
                definition.RootElement,
                cancellationToken
            );
    }

    // The customer answered. The code that stored the answer calls this, such as your mail intake or a job. It is no
    // route: a trigger does not ask who.
    public static async Task CustomerAnsweredAsync(
        IServiceProvider services,
        string companyId,
        Guid ticketId,
        CancellationToken cancellationToken
    )
    {
        await using AsyncServiceScope scope = services.CreateAsyncScope();
        // A context of its own, so that the ticket is read after the answer was saved.
        HelpdeskDb db = scope.ServiceProvider.GetRequiredService<HelpdeskDb>();
        Ticket? ticket = await db.Tickets.SingleOrDefaultAsync(
            t => t.Id == ticketId && t.CompanyId == companyId,
            cancellationToken
        );
        if (ticket is null)
        {
            return;
        }
        using IDisposable actor = scope
            .ServiceProvider.GetRequiredService<IAuditScope>()
            .RunAs(new AuditActor("job:answers", AuditActorKind.Service));
        IWorkflows workflows =
            scope.ServiceProvider.GetRequiredService<IWorkflows>();
        WorkflowMove? move = await workflows.TriggerAsync(
            db,
            ticket,
            "customer-answered",
            new PermissionActor(
                "helpdesk",
                "answers",
                PermissionActorKind.Workload
            ),
            cancellationToken
        );
        if (move is not null)
        {
            // Workflows.Changed when somebody moved the ticket first: call this again.
            await workflows.SaveAsync(db, cancellationToken);
        }
    }

    private static void MapTickets(WebApplication app)
    {
        RouteGroupBuilder tickets = app.MapGroup("/api/tickets");
        tickets.RequireAuthorization();
        tickets.RequireRateLimiting("api");

        // A new ticket gets its first state before the first save.
        tickets.MapPost(
            "/",
            async (
                NewTicket body,
                ClaimsPrincipal user,
                HelpdeskDb db,
                IWorkflows workflows,
                CancellationToken cancellationToken
            ) =>
            {
                string company = user.Company();
                // The assignee may close the ticket, so it is an agent of this company.
                if (
                    body.AssigneeId is { } assignee
                    && !await db.Agents.AnyAsync(
                        agent =>
                            agent.Id == assignee && agent.CompanyId == company,
                        cancellationToken
                    )
                )
                {
                    return Results.BadRequest();
                }
                // RequesterEmail stays null: your code sets it when the address is confirmed.
                Ticket ticket = new()
                {
                    CompanyId = company,
                    Subject = body.Subject,
                    AssigneeId = body.AssigneeId,
                    TimerRunning = true,
                };
                db.Add(ticket);
                await workflows.StartAsync(
                    db,
                    ticket,
                    user.Actor(),
                    cancellationToken
                );
                await workflows.SaveAsync(db, cancellationToken);
                return Results.Ok(new { ticket.Id });
            }
        );

        // The state and the buttons of this person.
        tickets.MapGet(
            "/{id:guid}/workflow",
            async (
                Guid id,
                string? lang,
                ClaimsPrincipal user,
                HelpdeskDb db,
                IWorkflows workflows,
                CancellationToken cancellationToken
            ) =>
            {
                Ticket? ticket = await db.Tickets.SingleOrDefaultAsync(
                    t => t.Id == id && t.CompanyId == user.Company(),
                    cancellationToken
                );
                return ticket is null
                    ? Results.NotFound()
                    : Results.Ok(
                        await workflows.ViewAsync(
                            db,
                            ticket,
                            user.Actor(),
                            lang,
                            cancellationToken
                        )
                    );
            }
        );

        // A button was pressed.
        tickets.MapPost(
            "/{id:guid}/moves",
            async (
                Guid id,
                MoveTicket body,
                string? lang,
                ClaimsPrincipal user,
                HelpdeskDb db,
                IWorkflows workflows,
                CancellationToken cancellationToken
            ) =>
            {
                // Your rule on who may open the ticket comes first.
                Ticket? ticket = await db.Tickets.SingleOrDefaultAsync(
                    t => t.Id == id && t.CompanyId == user.Company(),
                    cancellationToken
                );
                if (ticket is null)
                {
                    return Results.NotFound();
                }
                ticket.Resolution = body.Resolution ?? ticket.Resolution;
                await workflows.MoveAsync(
                    db,
                    ticket,
                    body.Transition,
                    user.Actor(),
                    lang,
                    body.Reason,
                    cancellationToken
                );
                await workflows.SaveAsync(db, cancellationToken);
                return Results.NoContent();
            }
        );

        // A save that has nothing to do with the workflow can now meet a conflict.
        tickets.MapPut(
            "/{id:guid}/subject",
            async (
                Guid id,
                RenameTicket body,
                ClaimsPrincipal user,
                HelpdeskDb db,
                CancellationToken cancellationToken
            ) =>
            {
                Ticket? ticket = await db.Tickets.SingleOrDefaultAsync(
                    t => t.Id == id && t.CompanyId == user.Company(),
                    cancellationToken
                );
                if (ticket is null)
                {
                    return Results.NotFound();
                }
                ticket.Subject = body.Subject;
                try
                {
                    await db.SaveChangesAsync(cancellationToken);
                }
                catch (DbUpdateConcurrencyException)
                {
                    // Somebody moved the ticket meanwhile: the person reads it again.
                    return Results.Conflict();
                }
                return Results.NoContent();
            }
        );
    }
}
```

Start it from `Program.cs`, after your own sign-in, and set `KeysPath` in the
configuration:

```csharp
using Helpdesk;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
// Register your authentication here.
await using WebApplication app = HelpdeskApp.Build(builder, "Data Source=helpdesk.db");
await app.RunAsync();
```

Before you run it:

- The rate limit `api` is one window that all callers share. Partition it by
  person.

- Generate a migration, or for a first try call `EnsureCreatedAsync` on the
  context, then `HelpdeskApp.SeedAsync` for each company.
- Your principal needs the claims that `Caller` and `HelpdeskWorkflowAccess`
  read, and your sign-in needs CSRF protection for browser writes.
- The step-up line needs [Tasselli sessions and
  assurance](/tasselli-dotnet/0.40.0/en/authorization#combine-permission-and-assurance). With another
  sign-in, replace it: without them the publish route fails.
- The example only stores notifications and mail. To send them, add the
  [notification dispatcher](/tasselli-dotnet/0.40.0/en/notifications#dispatch), the
  [mail dispatcher](/tasselli-dotnet/0.40.0/en/background-work) and the mail template
  `ticket-workflow` of the app `helpdesk`, which receives `title`, `text` and
  `link`. `AddTasselliWebhookStore` already runs a webhook dispatcher.
- The start logs a warning because `Ticket` has no row version (see
  [moves and conflicts](/tasselli-dotnet/0.40.0/en/workflows#moves-and-conflicts)).

## Declare a kind

A kind needs `State` and `Scope`. The rest is what an administrator can choose
from. A wrong declaration throws in `AddTasselliWorkflows`, and start fails
when a mapping is missing, when a declared permission is not in the
`PermissionCatalog`, or when a feature is registered but its type or tables are
missing. Start reads no database.

| Call | Gives the workflow |
| --- | --- |
| `Field` | A property of the entity itself. A related entity, a `double` and an enum with `[Flags]` are refused |
| `Person`, `People` | One person from columns of the entity, or several read from the database |
| `Address` | A confirmed mail address, with the language of its owner |
| `Computed` | A value read from other data, only when a condition or a text names it |
| `Permission` | A permission of the catalog that a transition may ask for |
| `Mark` | A mark for states, such as `won`, that your code can ask for |
| `Trigger` | Something your code reports |
| `Action` | Code a transition runs, with `Requires` or `Unrestricted` |
| `Variant` | The property with the subtype |
| `Since` | A property that gets the time of each move |
| `Link` | The path of the page of the entity, for what a transition sends |
| `TimeZone` | The IANA zone for days and texts; UTC without it |
| `Notifications`, `Mail`, `Webhook` | What a transition may send |

A text, number or `Guid` with `Options` is a choice. Options can be fixed or
read at run time, and an enum already has its names:

```csharp
.Field("category", t => t.CategoryId, field => field
    .Label("Category")
    .Options((services, scope, cancellationToken) =>
        services.GetRequiredService<ICategories>().ListAsync(scope, cancellationToken)))
.Field("margin", t => t.Margin, field => field.ConditionsOnly())
.People("watchers", async (t, db, cancellationToken) =>
    await db.Set<Watcher>()
        .Where(watcher => watcher.TicketId == t.Id)
        .Select(watcher => new AuthenticationSubject("helpdesk", watcher.UserId))
        .ToListAsync(cancellationToken))
.Computed("open-tasks", WorkflowFieldType.Number, async (t, db, cancellationToken) =>
    await db.Set<TicketTask>()
        .CountAsync(task => task.TicketId == t.Id && !task.Done, cancellationToken))
```

`ICategories`, `Watcher`, `TicketTask` and the extra properties of `Ticket` are
yours. `ListAsync` returns a `ValueTask<IReadOnlyList<WorkflowOption>>`.
`ConditionsOnly` keeps a value out of every text.

Three optional ports bring what only your database knows: `IWorkflowRoles` (the
roles and teams of a scope, and whether an actor holds one for an entity),
`IWorkflowVariants` (the variants offered by the editor) and
`IWorkflowCustomFields` (the fields a customer added, and their values). A
custom field appears as `custom.<key>`. One of type Person or Address is left
out and logged: only code declares those.

## Moves and conflicts

`IWorkflows` works on an entity that your context tracks:

| Call | Does |
| --- | --- |
| `ViewAsync` | The state and the transitions this actor may make |
| `StartAsync` | Gives an added entity its first state, before the first save |
| `MoveAsync` | Makes a transition, and with a reason also [one whose conditions are not met](/tasselli-dotnet/0.40.0/en/workflows#pass-conditions-with-a-reason) |
| `TriggerAsync` | Makes the first transition that answers to a trigger, or returns null |
| `PlaceAsync` | Sets a state without a transition: an import, a repair |
| `SaveAsync` | `SaveChangesAsync`, with `Workflows.Changed` for a lost race |
| `StatesAsync`, `WhereAsync` | States by meaning |

`MoveAsync` asks in this order: who, then whether the transition starts from the
state that was loaded, then the conditions. A refusal changes nothing in the
context. After that the state is set, the effects run and `SaveAsync` saves all
of it with your other changes. The scope and the variant come from the entity,
never from the request. Load the entity with a query: one you attached from a
request carries values that nobody read.

A page can be older than the entity. A transition from several states, or from
any, still passes after somebody else moved the entity meanwhile. To refuse
that, let the page send the key of the state it showed, compare it with the
loaded one before `MoveAsync`, and answer a conflict.

An entity moves once for each save. A second move before the save throws
`InvalidOperationException`.

`SaveAsync` turns a conflict into `Workflows.Changed` only when the conflict is
on an entity you moved in that context. In a serializable or snapshot
transaction the database refuses the later save itself, as a
`DbUpdateException`. A move is saved only where a failed save takes back every
row, so begin a transaction of yours with `Database.BeginTransaction`.
`SaveAsync` and `SaveChangesAsync` throw `InvalidOperationException` when
`AutoSavepointsEnabled` is false, on SQL Server with `MultipleActiveResultSets`,
in a `TransactionScope`, after `Database.EnlistTransaction`, and with
`AutoTransactionBehavior.Never` and no transaction.

The state is the concurrency token, so it does not cover the rest of the row:
somebody can empty the resolution between the check of the conditions and the
save. A row version on the entity, such as `IsRowVersion()` on SQL Server, turns
that into a conflict too. Start logs a warning for a kind without one. A
`Computed` field reads other rows, which no token covers: use a serializable
transaction if a task opened in that moment matters.

## Who may move

`who` is a list, and one match is enough.

| Entry | Asks |
| --- | --- |
| `{ "permission": "..." }` | `PermissionChecker`, with `PermissionResource(kind, key, scope)` |
| `{ "role": "..." }` | `IWorkflowRoles.HasAsync`, with the same resource |
| `{ "person": "assignee" }` | Whether the actor is that person, or one of those people |
| `{ "everyone": true }` | Nothing: you already decided that this person may open the entity |

A permission that an action `Requires` is asked too, whatever `who` says, and
an administrator cannot lower it. That holds for a trigger as well: give the
workload the permission, or its move is refused.

Rules on the actor read the values that were loaded, so a request cannot first
make its sender the assignee. A human actor is a person when the authority is
the same and its subject, read as a `Guid`, is the user id. When a human subject
is no `Guid`, every rule on persons refuses, also `not-actor`. A workload is
never a person.

A transition without `who` has no button: only its trigger makes it. To ask for
a role *and* for the assignee, put the second in the conditions.

`ViewAsync` leaves out what the actor may never do. A transition whose
conditions are not met is in the list with `Allowed` false and the message of
the administrator, and with `CanOverride` true when this actor may pass them
with a reason. A move the actor may not make and a transition that does not
exist get the same `Workflows.NotAllowed`.

## Conditions

Conditions are groups of `all` and `any`, up to three levels:

```json
"when": { "all": [
  { "field": "priority", "is": "one-of", "value": ["Urgent"] },
  { "any": [
    { "field": "resolution", "is": "not-empty" },
    { "field": "assignee", "is": "actor" }
  ] }
] }
```

| Field type | From | Operators, besides `empty` and `not-empty` | Value |
| --- | --- | --- | --- |
| Text | `string`, `Guid` | `equal`, `not-equal`, `contains`, `starts-with`, ignoring case | A text |
| Number | Integers, `decimal` | `equal`, `not-equal`, `less`, `at-most`, `more`, `at-least` | A number |
| Yes or no | `bool` | `yes`, `no` | None |
| Date | `DateOnly` | `before`, `after`, `on`, `older-than`, `within` | `"2026-12-31"`, or a number of days for the last two |
| Instant | `DateTimeOffset`, `DateTime` read as UTC | `before`, `after`, `older-than`, `within` | `"2026-12-31T18:00Z"`, or a duration such as `"P14D"` or `"PT2H"` for the last two |
| Choice | An enum, or a text, number or `Guid` with options | `one-of`, `none-of` | A list of option keys |
| Choices | A list of them | `any-of`, `all-of`, `none-of` | A list of option keys |
| Person | `Person`, `People` | `actor`, `not-actor` | None |
| Address | `Address` | None | None |

- **An empty value fails every operator except `empty`**, also the negative
  ones. `none-of` on a ticket without a category is false.
- A duration has weeks, days, hours and minutes (`P1W`, `P1DT12H`), not months.
- `within` looks in both directions: due within three days, and answered within
  three days.
- `contains` looks at the first 4,000 characters of the value. What comes later
  does not meet the condition.
- An enum is stored and compared by name, never by number.
- Conditions read the values in memory, so a resolution sent with the same
  request counts. Only `actor` and `not-actor` read the loaded values.
- There are no scripts, no regular expressions and no typed expressions.

When `MoveAsync` refuses with `Workflows.ConditionNotMet`, `UnmetConditions` of
the exception says what is missing, never with a value. Every entry of an `all`
group that is not met is listed with its JSON `Path`, its `Field` and its
`Operator`, such as `resolution` and `not-empty`. An `any` group that is not met
is one entry with its path alone, because each of its conditions would do. The
HTTP answer carries only the message of the administrator: **the name of a field
can tell a person something they may not see**, so your code chooses what to
show.

### Pass conditions with a reason

Sometimes a ticket has to be closed although a condition is not met. With
`override`, a transition says who may do that by writing why:

```json
{
  "key": "close", "from": ["new", "waiting"], "to": "closed", "label": { "en": "Close" },
  "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
  "when": { "all": [{ "field": "resolution", "is": "not-empty" }] },
  "message": { "en": "Write a resolution first." },
  "override": { "who": [{ "role": "team-lead" }] }
}
```

`override.who` has the same entries as `who`, 1 to 20 of them. A transition with
`override` needs `when` and `who`: whoever passes must be admitted by `who` and
by `override.who`. The override covers all the conditions of the transition, also
one such as "the requester, is not the actor", so choose those people with care.

Give what the person wrote to `MoveAsync`, as the route `/moves` of the example
does:

```csharp
await workflows.MoveAsync(
    db,
    ticket,
    body.Transition,
    user.Actor(),
    lang,
    body.Reason,
    cancellationToken
);
await workflows.SaveAsync(db, cancellationToken);
```

- **The conditions are met:** it is a normal move. The reason is ignored and
  stored nowhere.
- **They are not met, and the actor may pass:** the move is made with a reason of
  1 to 1,000 characters, without the white space around it. A longer one gets
  `Workflows.ReasonTooLong`.
- **In every other case**, without a reason too, the answer is the same
  `Workflows.ConditionNotMet` as before. It does not say that others may pass.

A reason passes conditions and nothing else: not the permission of an action, the
state the transition starts from, a definition that names something the
application no longer has, or a value that cannot be read. Nobody passes when a
condition compares a person with an actor whose subject is not a `Guid`: the
answer stays `Workflows.ConditionNotMet`. A trigger never uses a reason. When an entry of `override.who` is broken, somebody whom another entry admits
gets `Workflows.Broken`.

For a page, `CanOverride` of a transition (`canOverride` in JSON) says that this
actor may pass: ask for the reason there, and send it to the route that moves.
Your actions find `OverrideReason` and `Unmet` in the `WorkflowMove`. `Authority`
stays the entry of `who` that admitted the person.

**The reason is kept in the [audit entry](/tasselli-dotnet/0.40.0/en/workflows#audit) of the move, or the
move is refused.** So the override needs the audit trail:

- Without it, a definition with `override` cannot be published or seeded: it gets
  the problem `Workflows.Problem.AuditRequired`. `GET /kinds` answers `overrides`
  false for the kind, and a draft can still be saved.
- When you take the audit trail away later, nobody passes any more. The
  transition still works for whoever meets its conditions.
- Nobody passes for an entity with an empty key, or one whose key the database has
  not generated yet, because the audit has no entry for it.
- When an `IAuditCapturePolicy` switches the capture off for these entities, a
  move with a reason gets `Workflows.Broken`. This is known only when the entry is
  written, so the button is there, and the context is blocked as after [an effect
  that fails](/tasselli-dotnet/0.40.0/en/workflows#when-an-effect-fails).

The reason is free text about people. Tasselli puts it in no log, metric,
exception, notification, mail or webhook, and `WorkflowMove.ToString()` leaves it
out. A webhook whose data is the whole `WorkflowMove` as JSON does send it: name
the members you want. It has the retention and the erasure of the audit trail.

## Texts and languages

A definition lists its languages. Names, messages, titles and texts are objects
by language; the first language is required in each and stands in for the
others. `WorkflowOptions.Languages` limits which ones a workflow may use; empty
accepts every one. The `locale` you pass to `ViewAsync` and `MoveAsync` falls
back to its parent (`it-CH`, then `it`), then to the first language.

In titles and texts `{subject}` stands for a field, `{custom.size}` for a custom
field, and `{move.from}` and `{move.to}` for the names of the states. Write `{{`
and `}}` for a brace. A person, a `ConditionsOnly` field and a bool without
words for `yes` and `no` cannot be shown. Values are written in the language of
the text and the time zone of the kind. A title has no line break, a result
that is too long is cut, and a title that comes out blank becomes the name of
the transition, or at the start the name of the state.

## Effects

A transition runs its `then` list, and `start.then` runs when an entity starts,
in the order drawn.

| Entry | Does |
| --- | --- |
| `notify` | Publishes a [notification](/tasselli-dotnet/0.40.0/en/notifications#texts-in-the-publication) to persons in fields and to roles |
| `mail` | Adds a mail to an `Address` field: someone without an account |
| `webhook` | Publishes a [webhook](/tasselli-dotnet/0.40.0/en/outbound-webhooks) type you declared, with the data your code builds |
| `action` | Runs your `IWorkflowAction`, with the parameters the administrator chose |

- **Notifications.** There is one publication for each person and each role, so
  someone named and also in the role gets two. The person who made the move gets
  none. The type has `PublisherTexts`, and a role is a group of your
  `IInboxAccess`. One `notify` reaches at most 1,000 persons; more makes the
  move fail with `InvalidOperationException`, so use a role for a large group.
  The notifications of a move do not spend `NotificationOptions.PublishBudget`.
  A move publishes with the writer of Tasselli: an `INotificationWriter` that
  you replaced or decorated does not see it.
- **Mail.** `Mail` can adjust each item, for example to choose the sender. A
  `SupersedeKey` makes the move fail: it would replace an earlier mail even
  when the move does not commit.
- **Repeated moves** run the effects each time, so with a transition and one back
  a person can send the same notice or mail again and again. Put a rate limiting
  policy on the route that moves, or take an
  [action limit](/tasselli-dotnet/0.40.0/en/action-limits) for the entity before `MoveAsync`.
- **Empty recipients** are skipped and counted, and so is a mail address that
  the outbox refuses.
- **Order matters.** An action that sets the assignee before a `notify` reaches
  the new one. `People`, `Computed` and custom fields are read once, before the
  state changes.
- **Actions** are scoped services. They change tracked entities and add rows.
  They cannot save or move an entity, and changing the state of the moved entity
  throws. A parameter is declared with `Choice`, with fixed options or options
  read at run time.
- **Start effects** are not offered for an entity whose key the database
  generates: `WorkflowMove.EntityKey` is empty until the save. Make keys in the
  application, with `Guid.CreateVersion7()` for example, to have them.

The editor offers `notify`, `mail` and `webhook` only when the kind declares
them and you registered the feature.

### When an effect fails

Whatever throws stops the move, and nothing is saved. A role, a permission, an
option or a field that cannot be read fails before anything changes, and the
context stays usable. From the moment the state is set, so in an action, a
writer, the `Mail` adjustment, the webhook data or the audit entry, **the
context cannot save any more**: what the move had added is still in it, and a
second attempt would send "we closed your request" for a ticket that stayed
open. The same is true after a failed save, a lost race included.

```csharp
try
{
    await workflows.MoveAsync(db, ticket, "close", actor, locale, cancellationToken);
    await workflows.SaveAsync(db, cancellationToken);
}
catch (WorkflowException error) when (error.Code == WorkflowErrors.Changed)
{
    db.ChangeTracker.Clear();
    // Read the ticket again, and decide again.
}
```

Use `ChangeTracker.Clear()` and read the entity again, or take a new context.
`SaveChangesAsync` of a blocked context throws `InvalidOperationException` too.
Do not detach entries by hand: detaching all of them also lifts the block. A
context returned to a pool starts clean.

## Triggers, and why the order matters

Your code cannot know the transitions somebody drew, so it reports what
happened, and the administrator decides which transition answers. A trigger does
not ask `who`: your code decided. Whoever can make your code report a trigger
passes `who`, so report it from the mail intake or a job, not from a route that
any person can call. Conditions still apply. Of several transitions from a state
that answer to one trigger, the first whose conditions are met is made; one that
cannot be checked throws `Workflows.Broken` and stops the search. A trigger the
kind does not declare throws `InvalidOperationException`.

**Save the fact first, then read the entity again and report it.** With a
ticket read before the answer was saved, the trigger could find nothing to do
while an agent closes the ticket, and the answer would sit in a closed ticket.
When a transition is found and somebody moves the ticket first, the save answers
`Workflows.Changed`: start again from the read. A job opens
`IAuditScope.RunAs`, as the example does.

For something that happens after a time, such as closing silent tickets, a daily
job of yours reports a trigger, and the drawn transition has a condition such as
"last answer, older than P14D".

## Drafts and publication

A workflow has a version in force and, while somebody works on it, a draft.
`IWorkflowManagement` and the routes of `MapTasselliWorkflows` offer the same
operations. The service does no authorization: the routes ask
`IWorkflowAccess`, other code decides by itself.

- **Seed.** `SeedAsync` publishes version 1 when there is none and otherwise
  does nothing, also when two nodes call it at once. It passes the same
  validation as the editor. A move without a published workflow answers
  `Workflows.NotConfigured`, so seed when you create the tenant.
- **Variants.** Creating a workflow for a variant copies the version in force of
  the workflow without variant, which still decides until the copy is
  published. A variant without a workflow of its own uses that one.
- **Drafts** carry a revision. A write names the revision it read, and an older
  one gets `Workflows.DraftChanged`. A draft with problems is saved; only
  something that is no JSON object, over 256 KiB, deeper than 32 levels or with
  invalid Unicode is not.
- **Publishing** validates the draft whose revision the request names, so what
  a person looked at is what gets published. Each problem has a code and the
  JSON path of the place. Every node follows the new version at its next move:
  each move reads the number with one query, and no message is needed. A process
  keeps the definitions it read, up to 4 MiB of JSON for all scopes, and reads
  one that it left again at the next move. One without use for an hour leaves
  when another is added. `WhereAsync` needs only the states, which are kept apart,
  up to 40 MiB of memory.
- **Versions** never change. To go back, load an old version into the draft, add
  the states published since as retired, and publish a new number.

There is only one version in force, so a repaired rule is repaired for every
entity.

### In a transaction of yours

`IWorkflowManagement` commits on its own. `IWorkflowWriter` has `PublishAsync`
and `SeedAsync` with your context as first argument, and writes in its open
transaction, so a new company and its workflow are stored together or not at all:

```csharp
private static async Task OnboardAsync(
    HelpdeskDb db,
    IWorkflowWriter workflows,
    IAuditScope audits,
    Agent first,
    JsonElement definition,
    CancellationToken cancellationToken
)
{
    using IDisposable actor = audits.RunAs(
        new AuditActor("job:onboarding", AuditActorKind.Service)
    );
    await using IDbContextTransaction transaction =
        await db.Database.BeginTransactionAsync(cancellationToken);
    db.Add(first);
    await workflows.SeedAsync(
        db,
        "company:" + first.CompanyId,
        "ticket",
        null,
        definition,
        cancellationToken
    );
    await db.SaveChangesAsync(cancellationToken);
    await transaction.CommitAsync(cancellationToken);
}
```

It checks the same things and, like `IWorkflowManagement`, does no authorization.

- **A transaction is required**, from `Database.BeginTransaction` or
  `Database.UseTransaction`. Without one, in a `TransactionScope`, after
  `Database.EnlistTransaction` and on SQL Server with `MultipleActiveResultSets`
  it throws `InvalidOperationException` before it reads anything. The context
  must be the database of the scope, or it throws `Workflows.WrongStore`.
- **Your pending changes are saved first**, as `IWorkflows.SaveAsync` saves them,
  once the definition has passed its checks. They stay tracked and stay in your
  transaction, also when the publication is then refused. When `SeedAsync` returns
  false it saved nothing, so save before you commit.
- **A lost race is an error**: `Workflows.DraftChanged` for a publication and
  `Workflows.Changed` for a seed. A serializable or snapshot transaction can get
  the error of the database instead. Nothing of the publication is left in the
  context or in the transaction. Roll back; the call never repeats by itself.
- **To try again, start from a new context**, or call `ChangeTracker.Clear()` and
  make your changes again. After the rollback the old context still takes your
  rows for stored, so a second try would publish the workflow without them. With a
  retrying execution strategy all of this goes inside its delegate, your changes
  included.
- **Your ports are asked inside the transaction**, before the pending changes are
  saved: `IWorkflowRoles`, `IWorkflowVariants`, `IWorkflowCustomFields` and the
  options read at run time. One that reads in a context of its own does not see
  what you have not committed, and a definition that names it gets
  `Workflows.Invalid`. Save those rows before the call and let the port read
  through the same context, or commit them earlier.
- **The row of the workflow stays locked until you commit.** Another publication
  of it waits, and so does one of the first version of a variant, which also locks
  the workflow without variant. Publish near the end of the transaction, call no
  other system after it, and publish the workflow without variant before those of
  its variants.
- **Others see the version after the commit**; until then they move by the old
  one. Your context already uses the new one. After a rollback, or a rollback to a
  savepoint of yours, no node uses the version that never was, and the next
  publication takes its number.
- The audit entry is in the same transaction.

## States that go away

**A published state is retired, not deleted**: publishing a draft without it is
refused with `Workflows.Problem.RemovedState`. Nothing enters a retired state,
but its own transitions still work, so its entities can leave. Retired states do
not count towards the limit.

- An entity in a state its workflow lacks shows the key as name, has no buttons
  and answers `Workflows.OtherState`. `PlaceAsync` repairs it.
- The first workflow of a variant must hold the states of the workflow without
  variant, because its entities are in them.
- The variant chooses the rules. Whoever may change the variant of an entity
  decides which workflow holds from then on, so ask for a permission there as you
  would for a move.
- When your code changes the variant of an entity, call `PlaceAsync` in the same
  save if the new workflow lacks the state. Until then the workflow of the
  loaded variant decides.

A release can remove a field, an enum name, an action or a permission. A
transition that names it gets `Workflows.Broken`: it is shown disabled and
without a message, the editor marks it, and the other transitions work. A
condition is never skipped because it cannot be read. When the missing part is
in `who`, the entries that can still be checked decide first, and only someone
they admit learns that it is broken.

## Ask for entities by meaning

Names and states change, so your code asks for the category (to do, in
progress, done) or for a mark:

```csharp
Expression<Func<Ticket, bool>> open = await workflows.WhereAsync<Ticket>(
    db, scope, state => state.Category != WorkflowCategory.Done, cancellationToken);
List<Ticket> tickets = await db.Tickets
    .Where(ticket => ticket.CompanyId == companyId)
    .Where(open)
    .ToListAsync(cancellationToken);
```

The filter is on variant and state only: **filter by tenant yourself**. An
entity in a state its workflow lacks matches no filter. `StatesAsync` returns
the states in the order of the administrator, with the retired ones, for a board
or a filter.

## Tenants

Each call names its scope, and the context must be the database of that scope,
otherwise it throws `Workflows.WrongStore`, a 500. A host with one database
registers `AddTasselliSingleTenantDatabase`; one with a
[database per tenant](/tasselli-dotnet/0.40.0/en/tenant-databases#a-database-per-tenant) maps the
workflow tables and the entities in the tenant context and calls
`AddTasselliWorkflowStore` for it.

With [row isolation](/tasselli-dotnet/0.40.0/en/tenant-isolation), call `AddTasselliWorkflowStore`
before `AddTasselliTenantRows`, and set the tenant column before `StartAsync`,
because the scope is read from it. When a tenant leaves, `RemoveScopeAsync`
deletes its workflows; your entities are yours to remove.

## Every other save of the entity

`HasWorkflowState` makes the state a required concurrency token of at most 64
characters. So **every save of a ticket can now meet a conflict**: correcting
the subject while somebody moves it throws `DbUpdateConcurrencyException`, which
the exception handler answers with a 500. Catch it where you save the entity, as
for any concurrency token:

```csharp
try
{
    await db.SaveChangesAsync(cancellationToken);
}
catch (DbUpdateConcurrencyException)
{
    return Results.Conflict();
}
```

A save that changes the state without `StartAsync`, a move, a trigger or
`PlaceAsync` throws `InvalidOperationException` and saves nothing. The check
runs in `SaveChanges`: **it does not see `ExecuteUpdate` or SQL.**

## Audit

With the [audit trail](/tasselli-dotnet/0.40.0/en/audit-trail) registered:

- Every move, start and placement appends an entry of the entity with the
  states, `workflow.transition`, `workflow.version` and what admitted it, such
  as `permission:helpdesk.tickets.close`. A rule that protects or excludes the
  state property covers the transition too.
- A move that passed conditions with a reason has three more fields:
  `workflow.override` with the JSON paths of the conditions that were not met,
  `workflow.override-authority` with the entry of `override.who` that admitted the
  person, and `workflow.reason`. When the state is protected, the paths and the
  reason are too. When it is excluded, the paths are excluded, and the reason is protected,
  so that it is neither lost nor readable without the right to reveal it. Both
  need an `ISecretProtector`; without one the kind does not offer the override.
- A seed, a publication and `RemoveScopeAsync` write an entry of type
  `tasselli.workflow`. Your audit partition resolver gets `Scope`, `Kind` and
  `Variant` as values for these entries.
- For a seed and a publication that entry has `definition-sha256`, the SHA-256 of
  the definition as `workflow_versions` stores it, in UTF-8. Compare the two to
  see whether something other than a publication changed a version. The JSON that
  the routes answer can be written differently.
- All of them need an actor. A job or an onboarding step opens
  `IAuditScope.RunAs`; without one the call fails.
- The context must map the audit tables.
- An entity whose key the database makes has no workflow entry before its first
  save, only the captured one if it is an audited record.

There is no table of moves. Without the audit trail, store the `WorkflowMove`
you get, and use `Since` to keep the time of the last one. A definition names
fields and roles, never a person; the notifications, mails and webhooks have
the erasure of their own features.

The meter `Tasselli.Workflows` counts `tasselli.workflows.recipients.skipped`,
tagged `effect` (`notify` or `mail`).

## Routes

`MapTasselliWorkflows(prefix, authorizationPolicy, rateLimitPolicy)` maps these.
Every route takes `?scope=`, asks `IWorkflowAccess.CanManageAsync` for the kind
and answers 404 `Workflows.NotFound` when refused, the same as for an unknown
id. Someone who may manage no kind in the scope gets it before the database of
the scope is opened. Answers use the Tasselli result envelope with
`Cache-Control: no-store`.

| Route | Does |
| --- | --- |
| `GET /kinds` (`&variant=`) | What the editor can offer: fields with operators, permissions, roles, marks, triggers, actions, languages, limits, and whether conditions can be passed with a reason |
| `GET /workflows`, `POST /workflows` `{kind, variant}` | Lists them; creates one for a variant, or returns the one it has |
| `GET /workflows/{id}` | The version in force, the draft and the problems of each |
| `PUT /workflows/{id}/draft` `{revision, definition}` | Saves the draft |
| `DELETE /workflows/{id}/draft` (`&revision=`) | Throws it away, and with it a workflow never published |
| `POST /workflows/{id}/publish` `{revision}` | Validates and publishes. The revision is then one higher |
| `GET /workflows/{id}/versions`, `/{number}` | Earlier versions |

The call returns `WorkflowRoutes(Group, Publish)`. Add to `Publish` what a
publication needs: a step-up, as in the example, or an
[action confirmation](/tasselli-dotnet/0.40.0/en/action-confirmation), for which
`WorkflowPublishInput.ResolveAsync` gives the revision and the name of what gets
published. Every publication stores a version for good: where your customers
draw, `Publish.RequireRateLimiting` with a stricter policy replaces the one of
the group for this route.

## Limits and errors

| Limit | Value |
| --- | --- |
| Workflows for each kind and scope | 64, up to 512 with `WorkflowOptions.MaximumWorkflows`; creations at the same moment can pass it |
| States, without the retired ones | 64 |
| Transitions | 256 |
| Languages | 16 |
| Definition | 256 KiB of JSON |
| Keys of states, transitions and fields | 1 to 64 letters, digits, `-` or `_` |
| Entries of `who`, and of `override.who` | 20 each |
| Conditions of a transition, levels of groups | 20, 3 |
| Options that one condition names | 256 |
| Characters of a value that `contains` looks at | 4,000 |
| Effects of a transition | 10 |
| Recipients drawn in one `notify` | 20 |
| Persons that one `notify` reaches | 1,000 |
| Names and titles, texts and messages | 160 and 1,000 characters |
| A reason | 1,000 characters |
| People a webhook is about | 8 |

| Code | Status | When |
| --- | --- | --- |
| `Workflows.NotAllowed` | 403 | `who` or the permission of an action refuses, or the transition does not exist |
| `Workflows.OtherState` | 409 | The transition does not start from the current state, or leads to a retired one |
| `Workflows.ConditionNotMet` | 409 | With the message of the administrator, never a value; `UnmetConditions` of the exception says more |
| `Workflows.ReasonTooLong` | 422 | The reason has more than 1,000 characters, only for somebody who may pass the conditions |
| `Workflows.Changed` | 409 | Another request changed the entity first, or the workflow that `IWorkflowWriter` seeds |
| `Workflows.Broken` | 409 | The definition names something the application no longer has, or the audit trail does not keep the reason of a move |
| `Workflows.NotConfigured` | 409 | No workflow is published for the kind in this scope |
| `Workflows.DraftChanged` | 409 | The draft has another revision |
| `Workflows.Invalid` | 422 | The definition has problems, listed |
| `Workflows.InvalidRequest` | 400 | A request cannot be read, or names a variant that is not offered |
| `Workflows.LimitReached` | 409 | Too many workflows |
| `Workflows.NotFound` | 404 | No access, or no such workflow |
| `Workflows.WrongStore` | 500 | The context is not the database of the scope |

`IWorkflows`, `IWorkflowManagement` and `IWorkflowWriter` throw
`WorkflowException` with the code.
`UseTasselliExceptionHandler` answers it with the status above.

## Upgrade notes

For a host that adds workflows to an existing entity:

1. Map the tables with `ApplyTasselliWorkflows` and each state with
   `HasWorkflowState`, and generate the migration with your EF tooling. It adds
   `workflows` and `workflow_versions`, and the column of the state or its
   constraints.
2. Give the existing rows a state before anyone moves them. A new column needs
   the key of a state as its default in the migration. A column that stored an
   enum as text can stay, with the names as keys.
3. Seed a workflow for each tenant you already have. It must hold every state
   your rows use: an entity in another one has no buttons until `PlaceAsync`.
4. Replace the code that sets the state with `MoveAsync`, `TriggerAsync` or
   `PlaceAsync`, and look for `ExecuteUpdate` and SQL that set it.
5. Catch `DbUpdateConcurrencyException` in your other saves of the entity.

## What is not there

- Setting or assigning a field without an action of yours.
- A form of a transition, and step-up or a second person for one transition.
- Timers: a job of yours reports a trigger.
- Two independent states on one entity, parallel branches and subprocesses. An
  action cannot start a move: code that closes the subtasks of a task moves them
  itself, in the same save.
- A history table, a count of entities in each state, and trying a draft on one
  entity before publishing.
- Comparing two fields, and the name of the person who moved in a text.
- A ready-made editor page. These packages give the routes and the
  `WorkflowView` for your pages.
