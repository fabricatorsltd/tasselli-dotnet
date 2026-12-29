# Lasciare che gli amministratori disegnino i workflow

Un helpdesk o uno strumento di progetto costruito su Tasselli può lasciare che un
amministratore disegni, mentre l'applicazione è in esecuzione, gli stati di un
ticket o di un'attività e le transizioni tra loro: chi può fare ciascuna, cosa
deve essere vero per l'entità e cosa succede dopo. Tasselli conserva e versiona
il disegno, decide ogni transizione sul server e aggiunge al tuo `DbContext` il
nuovo stato, le notifiche, le mail e i webhook, così che vengano salvati
insieme.

Lo contengono tre pacchetti: `Tasselli.Workflows` (definizioni, validazione,
condizioni e contratto di gestione),
`Tasselli.Workflows.EntityFrameworkCore` (tipi, mosse e due tabelle) e
`Tasselli.Workflows.AspNetCore` (le route di un editor). Un host che non li
registra non vede nessun cambiamento: nessun servizio, nessuna tabella e nessuna
route. Non c'è nessun lavoro in background.

Riguarda lo stato di una singola entità, come in un issue tracker. Non è un
motore per processi lunghi con timer e rami paralleli.

## Cosa richiede ancora un rilascio

| Disegnato a runtime, senza rilascio | Dichiarato nel codice, richiede un rilascio |
| --- | --- |
| Stati, i loro nomi, ordine e categoria | Quale entità ha un workflow e quale proprietà contiene lo stato |
| Transizioni, chi può farle, condizioni, messaggi | Quali proprietà un workflow può leggere |
| A chi viene detto cosa, e il testo | Azioni, trigger, mark e permessi |
| Condizioni sui campi personalizzati di un cliente | Da dove vengono campi personalizzati, ruoli e varianti |

Serve un rilascio anche per impostare o assegnare un campo come parte di una
transizione (lo fa un'azione), per chiedere valori in un modulo della
transizione, per far succedere qualcosa dopo un certo tempo senza un tuo job,
per confrontare due campi tra loro e per nominare in un testo la persona che ha
fatto la mossa.

## Termini

- **Tipo (kind):** un tipo di entità con uno stato, come `ticket`, dichiarato nel
  codice.
- **Workflow:** gli stati e le transizioni di un tipo, per uno scope e una
  variante.
- **Scope:** il tenant. Da 1 a 200 lettere ASCII, cifre, `.`, `_`, `:`, `/` o
  `-`; gli scope sotto `tasselli:` sono rifiutati.
- **Variante:** un sottotipo dentro un tipo, come "incident", che può avere un
  workflow proprio.
- **Transizione:** un passo con un nome da uno o più stati a un altro. Una
  persona vede un pulsante.
- **Mossa (move):** una transizione fatta su un'entità.
- **Trigger:** qualcosa che il tuo codice segnala, come "il cliente ha
  risposto".
- **Azione:** codice tuo che una transizione esegue.

## Cosa decidi tu

Tasselli non può decidere queste cose al posto tuo:

- **Chi può aprire un'entità.** Caricala con la tua regola di tenant e di accesso
  prima di chiamare `IWorkflows`.
- **Chi può disegnare**, tramite `IWorkflowAccess`. Chi disegna decide chi può
  cambiare lo stato di ogni entità di quel tipo nello scope: concedi il diritto
  come concedi la gestione degli utenti.
- **Cosa un workflow può leggere.** Chi disegna può venire a sapere ogni campo
  dichiarato, per esempio osservando dove compare un pulsante.
- **Chi può assegnare.** Con `{ "person": "assignee" }` in `who`, chi può
  impostare l'assegnatario decide anche chi può chiudere. Controlla che
  l'assegnatario appartenga al tenant.
- **Chi può chiamare `PlaceAsync`**, che imposta uno stato senza nessuna regola.
- **Quale indirizzo è confermato.** Restituisci null da `Address` finché non lo
  è, altrimenti chiunque apra un ticket con l'indirizzo di un'altra persona fa
  scrivere la tua applicazione a quella persona.
- **Cosa richiede la pubblicazione**, per esempio un secondo fattore.
- **Il primo workflow di ogni tenant**, e lo stato delle righe che hai già (vedi
  le [note di aggiornamento](/tasselli-dotnet/0.40.0/en/workflows#upgrade-notes)).

Se puoi, tieni fuori dai titoli il testo scritto da estranei, come l'oggetto del
loro ticket: un programma di posta rende cliccabile un link che vi si trova.

## Un esempio completo

Un piccolo helpdesk su SQLite. Un ticket parte da "new"; il suo assegnatario, o
un agente con il permesso di chiudere, può chiuderlo quando ha una risoluzione;
la chiusura avvisa l'assegnatario, scrive al richiedente, pubblica un webhook e
ferma i timer; una risposta del cliente lo riapre. Il codice è compilato ed
eseguito dai test di Tasselli.

Fai riferimento a `Tasselli.Workflows.EntityFrameworkCore` e
`Tasselli.Workflows.AspNetCore`. L'esempio usa anche
`Tasselli.Authentication.AspNetCore` (lo step-up),
`Tasselli.Security.DataProtection` (le chiavi),
`Tasselli.Templating.Scriban` (i template delle mail) e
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

### L'entità e il contesto

Lo stato è una colonna di testo che contiene la chiave di uno stato, non un enum.
`ApplyTasselliWorkflows` mappa le due tabelle e `HasWorkflowState` lo stato. Le
altre chiamate mappano ciò che scrive una transizione di questo esempio.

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

### Cosa risponde il tuo codice

Un'azione cambia ciò che il contesto traccia e non salva mai. `IWorkflowAccess`
dice chi può disegnare. L'authorizer dei permessi, l'attore dell'audit, il
catalogo delle traduzioni e la porta dell'inbox sono ciò che
l'[autorizzazione](/tasselli-dotnet/0.40.0/en/authorization), l'[audit trail](/tasselli-dotnet/0.40.0/en/audit-trail) e le
[notifiche](/tasselli-dotnet/0.40.0/en/notifications) chiedono a qualsiasi host; un'applicazione che li
usa li ha già.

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

### L'host

`HelpdeskApp` registra tutto, mappa le route dei ticket e dell'editor e carica il
primo workflow di un'azienda.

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

Avvialo da `Program.cs`, dopo il tuo accesso, e imposta `KeysPath` nella
configurazione:

```csharp
using Helpdesk;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);
// Register your authentication here.
await using WebApplication app = HelpdeskApp.Build(builder, "Data Source=helpdesk.db");
await app.RunAsync();
```

Prima di eseguirlo:

- Il limite di frequenza `api` è un'unica finestra condivisa da tutti i
  chiamanti. Partizionalo per persona.

- Genera una migrazione, oppure per una prima prova chiama `EnsureCreatedAsync`
  sul contesto, poi `HelpdeskApp.SeedAsync` per ogni azienda.
- Il tuo principal ha bisogno dei claim che `Caller` e `HelpdeskWorkflowAccess`
  leggono, e il tuo accesso ha bisogno della protezione CSRF per le scritture del
  browser.
- La riga dello step-up richiede [sessioni e assurance di
  Tasselli](/tasselli-dotnet/0.40.0/en/authorization#combine-permission-and-assurance). Con un altro
  accesso, sostituiscila: senza di esse la route di pubblicazione fallisce.
- L'esempio si limita a salvare notifiche e mail. Per inviarle aggiungi il
  [dispatcher delle notifiche](/tasselli-dotnet/0.40.0/en/notifications#dispatch), il
  [dispatcher delle mail](/tasselli-dotnet/0.40.0/en/background-work) e il template di mail
  `ticket-workflow` dell'app `helpdesk`, che riceve `title`, `text` e `link`.
  `AddTasselliWebhookStore` esegue già un dispatcher dei webhook.
- All'avvio compare un avviso perché `Ticket` non ha una versione di riga (vedi
  [mosse e conflitti](/tasselli-dotnet/0.40.0/en/workflows#moves-and-conflicts)).

## Dichiarare un tipo

Un tipo richiede `State` e `Scope`. Il resto è ciò tra cui un amministratore può
scegliere. Una dichiarazione sbagliata genera un'eccezione in
`AddTasselliWorkflows`, e l'avvio fallisce quando manca una mappatura, quando un
permesso dichiarato non è nel `PermissionCatalog` o quando una funzione è
registrata ma mancano il suo tipo o le sue tabelle. L'avvio non legge nessun
database.

| Chiamata | Dà al workflow |
| --- | --- |
| `Field` | Una proprietà dell'entità stessa. Un'entità collegata, un `double` e un enum con `[Flags]` sono rifiutati |
| `Person`, `People` | Una persona da colonne dell'entità, o diverse lette dal database |
| `Address` | Un indirizzo mail confermato, con la lingua del suo titolare |
| `Computed` | Un valore letto da altri dati, solo quando una condizione o un testo lo nomina |
| `Permission` | Un permesso del catalogo che una transizione può richiedere |
| `Mark` | Un contrassegno per gli stati, come `won`, che il tuo codice può chiedere |
| `Trigger` | Qualcosa che il tuo codice segnala |
| `Action` | Codice che una transizione esegue, con `Requires` o `Unrestricted` |
| `Variant` | La proprietà con il sottotipo |
| `Since` | Una proprietà che riceve l'ora di ogni mossa |
| `Link` | Il percorso della pagina dell'entità, per ciò che una transizione invia |
| `TimeZone` | La zona IANA per giorni e testi; UTC se manca |
| `Notifications`, `Mail`, `Webhook` | Cosa può inviare una transizione |

Un testo, un numero o un `Guid` con `Options` è una scelta. Le opzioni possono
essere fisse o lette a runtime, e un enum ha già i suoi nomi:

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

`ICategories`, `Watcher`, `TicketTask` e le proprietà in più di `Ticket` sono
tuoi. `ListAsync` restituisce un `ValueTask<IReadOnlyList<WorkflowOption>>`.
`ConditionsOnly` tiene un valore fuori da ogni testo.

Tre porte facoltative portano ciò che sa solo il tuo database: `IWorkflowRoles`
(i ruoli e i team di uno scope, e se un attore ne ha uno per un'entità),
`IWorkflowVariants` (le varianti offerte dall'editor) e
`IWorkflowCustomFields` (i campi aggiunti da un cliente e i loro valori). Un
campo personalizzato compare come `custom.<key>`. Quello di tipo Person o
Address è escluso e registrato nel log: solo il codice li dichiara.

## Mosse e conflitti

`IWorkflows` lavora su un'entità che il tuo contesto traccia:

| Chiamata | Fa |
| --- | --- |
| `ViewAsync` | Lo stato e le transizioni che questo attore può fare |
| `StartAsync` | Dà il primo stato a un'entità aggiunta, prima del primo salvataggio |
| `MoveAsync` | Fa una transizione, e con un motivo anche [una le cui condizioni non sono soddisfatte](/tasselli-dotnet/0.40.0/en/workflows#pass-conditions-with-a-reason) |
| `TriggerAsync` | Fa la prima transizione che risponde a un trigger, oppure restituisce null |
| `PlaceAsync` | Imposta uno stato senza transizione: un'importazione, una riparazione |
| `SaveAsync` | `SaveChangesAsync`, con `Workflows.Changed` per una gara persa |
| `StatesAsync`, `WhereAsync` | Gli stati per significato |

`MoveAsync` chiede in quest'ordine: chi, poi se la transizione parte dallo stato
che era stato caricato, poi le condizioni. Un rifiuto non cambia nulla nel
contesto. Dopo, lo stato viene impostato, gli effetti vengono eseguiti e
`SaveAsync` salva tutto con le tue altre modifiche. Lo scope e la variante
vengono dall'entità, mai dalla richiesta. Carica l'entità con una query: una
collegata al contesto a partire da una richiesta porta valori che nessuno ha
letto.

Una pagina può essere più vecchia dell'entità. Una transizione da più stati, o
da qualsiasi stato, passa anche se nel frattempo qualcun altro ha mosso
l'entità. Per rifiutarla, fai inviare alla pagina la chiave dello stato che
mostrava, confrontala con quella caricata prima di `MoveAsync` e rispondi con un
conflitto.

Un'entità si muove una volta per ogni salvataggio. Una seconda mossa prima del
salvataggio genera `InvalidOperationException`.

`SaveAsync` trasforma un conflitto in `Workflows.Changed` solo quando il
conflitto è su un'entità che hai mosso in quel contesto. In una transazione
serializzabile o snapshot è il database stesso a rifiutare il salvataggio
successivo, con una `DbUpdateException`. Una mossa viene salvata solo dove un
salvataggio fallito annulla ogni riga, quindi apri una tua transazione con
`Database.BeginTransaction`. `SaveAsync` e `SaveChangesAsync` generano
`InvalidOperationException` quando `AutoSavepointsEnabled` è false, su SQL
Server con `MultipleActiveResultSets`, in un `TransactionScope`, dopo
`Database.EnlistTransaction`, e con `AutoTransactionBehavior.Never` e nessuna
transazione.

Lo stato è il token di concorrenza, quindi non copre il resto della riga:
qualcuno può svuotare la risoluzione tra il controllo delle condizioni e il
salvataggio. Una versione di riga sull'entità, come `IsRowVersion()` su SQL
Server, trasforma anche questo in un conflitto. L'avvio registra un avviso per
un tipo che non ce l'ha. Un campo `Computed` legge altre righe, che nessun token
copre: usa una transazione serializzabile se conta un'attività aperta in
quell'istante.

## Chi può muovere

`who` è un elenco, e basta una corrispondenza.

| Voce | Chiede |
| --- | --- |
| `{ "permission": "..." }` | `PermissionChecker`, con `PermissionResource(kind, key, scope)` |
| `{ "role": "..." }` | `IWorkflowRoles.HasAsync`, con la stessa risorsa |
| `{ "person": "assignee" }` | Se l'attore è quella persona, o una di quelle persone |
| `{ "everyone": true }` | Nulla: hai già deciso che questa persona può aprire l'entità |

Viene chiesto anche il permesso che un'azione `Requires`, qualunque cosa dica
`who`, e un amministratore non può abbassarlo. Vale anche per un trigger: dai il
permesso al workload, altrimenti la sua mossa è rifiutata.

Le regole sull'attore leggono i valori che erano stati caricati, così una
richiesta non può prima rendere il suo mittente l'assegnatario. Un attore umano
è una persona quando l'autorità è la stessa e il suo subject, letto come `Guid`,
è l'id utente. Quando il subject di un umano non è un `Guid`, ogni regola sulle
persone rifiuta, anche `not-actor`. Un workload non è mai una persona.

Una transizione senza `who` non ha pulsante: la fa solo il suo trigger. Per
chiedere un ruolo *e* l'assegnatario, metti il secondo nelle condizioni.

`ViewAsync` omette ciò che l'attore non potrà mai fare. Una transizione le cui
condizioni non sono soddisfatte è nell'elenco con `Allowed` false e il messaggio
dell'amministratore, e con `CanOverride` true quando questo attore può superarle
con un motivo. Una mossa che l'attore non può fare e una transizione che
non esiste ricevono lo stesso `Workflows.NotAllowed`.

## Condizioni

Le condizioni sono gruppi di `all` e `any`, fino a tre livelli:

```json
"when": { "all": [
  { "field": "priority", "is": "one-of", "value": ["Urgent"] },
  { "any": [
    { "field": "resolution", "is": "not-empty" },
    { "field": "assignee", "is": "actor" }
  ] }
] }
```

| Tipo di campo | Da | Operatori, oltre a `empty` e `not-empty` | Valore |
| --- | --- | --- | --- |
| Testo | `string`, `Guid` | `equal`, `not-equal`, `contains`, `starts-with`, ignorando maiuscole e minuscole | Un testo |
| Numero | Interi, `decimal` | `equal`, `not-equal`, `less`, `at-most`, `more`, `at-least` | Un numero |
| Sì o no | `bool` | `yes`, `no` | Nessuno |
| Data | `DateOnly` | `before`, `after`, `on`, `older-than`, `within` | `"2026-12-31"`, o un numero di giorni per gli ultimi due |
| Istante | `DateTimeOffset`, `DateTime` letto come UTC | `before`, `after`, `older-than`, `within` | `"2026-12-31T18:00Z"`, o una durata come `"P14D"` o `"PT2H"` per gli ultimi due |
| Scelta | Un enum, o un testo, numero o `Guid` con opzioni | `one-of`, `none-of` | Un elenco di chiavi di opzione |
| Scelte | Un elenco di esse | `any-of`, `all-of`, `none-of` | Un elenco di chiavi di opzione |
| Persona | `Person`, `People` | `actor`, `not-actor` | Nessuno |
| Indirizzo | `Address` | Nessuno | Nessuno |

- **Un valore vuoto fa fallire ogni operatore tranne `empty`**, anche quelli
  negativi. `none-of` su un ticket senza categoria è falso.
- Una durata ha settimane, giorni, ore e minuti (`P1W`, `P1DT12H`), non mesi.
- `within` guarda in entrambe le direzioni: in scadenza entro tre giorni, e
  risposto negli ultimi tre giorni.
- `contains` guarda i primi 4.000 caratteri del valore. Ciò che viene dopo non
  soddisfa la condizione.
- Un enum è conservato e confrontato per nome, mai per numero.
- Le condizioni leggono i valori in memoria, quindi conta la risoluzione inviata
  con la stessa richiesta. Solo `actor` e `not-actor` leggono i valori caricati.
- Non ci sono script, espressioni regolari né espressioni scritte a mano.

Quando `MoveAsync` rifiuta con `Workflows.ConditionNotMet`, `UnmetConditions`
dell'eccezione dice che cosa manca, mai con un valore. Ogni voce di un gruppo
`all` che non è soddisfatta è elencata con il suo `Path` JSON, il suo `Field` e
il suo `Operator`, come `resolution` e `not-empty`. Un gruppo `any` non
soddisfatto è una voce sola con il solo percorso, perché basterebbe una qualsiasi
delle sue condizioni. La risposta HTTP porta solo il messaggio
dell'amministratore: **il nome di un campo può dire a una persona qualcosa che
non può vedere**, quindi è il tuo codice a scegliere che cosa mostrare.

### Superare le condizioni con un motivo

A volte un ticket va chiuso anche se una condizione non è soddisfatta. Con
`override`, una transizione dice chi può farlo scrivendo il perché:

```json
{
  "key": "close", "from": ["new", "waiting"], "to": "closed", "label": { "en": "Close" },
  "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
  "when": { "all": [{ "field": "resolution", "is": "not-empty" }] },
  "message": { "en": "Write a resolution first." },
  "override": { "who": [{ "role": "team-lead" }] }
}
```

`override.who` ha le stesse voci di `who`, da 1 a 20. Una transizione con
`override` richiede `when` e `who`: chi supera le condizioni deve essere ammesso
da `who` e da `override.who`. L'override vale per tutte le condizioni della
transizione, anche per una come "il richiedente non è l'attore", quindi scegli
quelle persone con cura.

Passa a `MoveAsync` ciò che la persona ha scritto, come fa la route `/moves`
dell'esempio:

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

- **Le condizioni sono soddisfatte:** è una mossa normale. Il motivo è ignorato e
  non viene conservato da nessuna parte.
- **Non sono soddisfatte, e l'attore può superarle:** la mossa viene fatta con un
  motivo da 1 a 1.000 caratteri, senza contare gli spazi intorno. Uno più lungo
  riceve `Workflows.ReasonTooLong`.
- **In ogni altro caso**, anche senza un motivo, la risposta è lo stesso
  `Workflows.ConditionNotMet` di prima. Non dice che altri possono superarle.

Un motivo supera le condizioni e nient'altro: non il permesso di un'azione, lo
stato da cui parte la transizione, una definizione che nomina qualcosa che
l'applicazione non ha più, o un valore che non si può leggere. Nessuno le supera
quando una condizione confronta una persona con un attore il cui subject non è un
`Guid`: la risposta resta `Workflows.ConditionNotMet`. Un trigger non usa mai un
motivo. Quando una voce di `override.who` è rotta, chi è ammesso da un'altra voce
riceve `Workflows.Broken`.

Per una pagina, `CanOverride` di una transizione (`canOverride` nel JSON) dice che
questo attore può superarle: chiedi lì il motivo e invialo alla route che muove.
Le tue azioni trovano `OverrideReason` e `Unmet` nel `WorkflowMove`. `Authority`
resta la voce di `who` che ha ammesso la persona.

**Il motivo è conservato nella [voce di audit](/tasselli-dotnet/0.40.0/en/workflows#audit) della mossa,
oppure la mossa è rifiutata.** Per questo l'override richiede l'audit trail:

- Senza, una definizione con `override` non può essere pubblicata né usata per un
  seed: riceve il problema `Workflows.Problem.AuditRequired`. `GET /kinds`
  risponde `overrides` false per il tipo, e una bozza si può comunque salvare.
- Se togli l'audit trail in seguito, nessuno supera più le condizioni. La
  transizione funziona ancora per chi le soddisfa.
- Nessuno le supera per un'entità con una chiave vuota, o la cui chiave non è
  ancora stata generata dal database, perché l'audit non ha una voce per essa.
- Quando una `IAuditCapturePolicy` spegne la cattura per queste entità, una mossa
  con un motivo riceve `Workflows.Broken`. Lo si sa solo quando la voce viene
  scritta, quindi il pulsante c'è, e il contesto è bloccato come dopo [un effetto che
  fallisce](/tasselli-dotnet/0.40.0/en/workflows#when-an-effect-fails).

Il motivo è testo libero su persone. Tasselli non lo mette in nessun log, metrica,
eccezione, notifica, mail o webhook, e `WorkflowMove.ToString()` lo omette. Un
webhook i cui dati sono l'intero `WorkflowMove` come JSON invece lo invia: nomina i
membri che vuoi. Ha la conservazione e la cancellazione dell'audit trail.

## Testi e lingue

Una definizione elenca le sue lingue. Nomi, messaggi, titoli e testi sono
oggetti per lingua; la prima lingua è obbligatoria in ciascuno e sostituisce le
altre. `WorkflowOptions.Languages` limita quelle che un workflow può usare; vuoto
le accetta tutte. Il `locale` che passi a `ViewAsync` e `MoveAsync` ripiega sul
genitore (`it-CH`, poi `it`), poi sulla prima lingua.

Nei titoli e nei testi `{subject}` sta per un campo, `{custom.size}` per un campo
personalizzato, e `{move.from}` e `{move.to}` per i nomi degli stati. Scrivi `{{`
e `}}` per una parentesi graffa. Non si possono mostrare una persona, un campo
`ConditionsOnly` e un bool senza parole per `yes` e `no`. I valori sono scritti
nella lingua del testo e nel fuso orario del tipo. Un titolo non ha interruzioni
di riga, un risultato troppo lungo viene tagliato, e un titolo che risulta vuoto
diventa il nome della transizione, o all'avvio il nome dello stato.

## Effetti

Una transizione esegue la sua lista `then`, e `start.then` viene eseguita quando
un'entità parte, nell'ordine disegnato.

| Voce | Fa |
| --- | --- |
| `notify` | Pubblica una [notifica](/tasselli-dotnet/0.40.0/en/notifications#texts-in-the-publication) a persone dei campi e a ruoli |
| `mail` | Aggiunge una mail a un campo `Address`: qualcuno senza account |
| `webhook` | Pubblica un tipo di [webhook](/tasselli-dotnet/0.40.0/en/outbound-webhooks) che hai dichiarato, con i dati costruiti dal tuo codice |
| `action` | Esegue la tua `IWorkflowAction`, con i parametri scelti dall'amministratore |

- **Notifiche.** C'è una pubblicazione per ogni persona e per ogni ruolo, quindi
  chi è nominato ed è anche nel ruolo ne riceve due. Chi ha fatto la mossa non
  ne riceve. Il tipo ha `PublisherTexts`, e un ruolo è un gruppo del tuo
  `IInboxAccess`. Un `notify` raggiunge al massimo 1.000 persone; di più fa
  fallire la mossa con `InvalidOperationException`, quindi per un gruppo grande
  usa un ruolo. Le notifiche di una mossa non consumano
  `NotificationOptions.PublishBudget`. Una mossa pubblica con il writer di
  Tasselli: un `INotificationWriter` che hai sostituito o decorato non la vede.
- **Mail.** `Mail` può adattare ogni elemento, per esempio per scegliere il
  mittente. Una `SupersedeKey` fa fallire la mossa: sostituirebbe una mail
  precedente anche quando la mossa non viene salvata.
- **Le mosse ripetute** eseguono gli effetti ogni volta, quindi con una
  transizione e una di ritorno una persona può inviare più volte lo stesso avviso
  o la stessa mail. Metti una policy di rate limiting sulla route che muove, o
  acquisisci un [limite di azione](/tasselli-dotnet/0.40.0/en/action-limits) per l'entità prima di
  `MoveAsync`.
- **I destinatari vuoti** vengono saltati e contati, e così un indirizzo mail che
  l'outbox rifiuta.
- **L'ordine conta.** Un'azione che imposta l'assegnatario prima di un `notify`
  raggiunge quello nuovo. `People`, `Computed` e i campi personalizzati sono letti
  una sola volta, prima che lo stato cambi.
- **Le azioni** sono servizi scoped. Cambiano entità tracciate e aggiungono
  righe. Non possono salvare né muovere un'entità, e cambiare lo stato
  dell'entità mossa genera un'eccezione. Un parametro si dichiara con `Choice`,
  con opzioni fisse o lette a runtime.
- **Gli effetti all'avvio** non sono offerti per un'entità la cui chiave è
  generata dal database: `WorkflowMove.EntityKey` è vuota fino al salvataggio.
  Per averli, crea le chiavi nell'applicazione, per esempio con
  `Guid.CreateVersion7()`.

L'editor offre `notify`, `mail` e `webhook` solo quando il tipo li dichiara e hai
registrato la funzione.

### Quando un effetto fallisce

Qualunque eccezione ferma la mossa, e non viene salvato nulla. Un ruolo, un
permesso, un'opzione o un campo che non si riesce a leggere fallisce prima che
cambi qualcosa, e il contesto resta utilizzabile. Dal momento in cui lo stato è
impostato, quindi in un'azione, un writer, l'adattamento di `Mail`, i dati del
webhook o la voce di audit, **il contesto non può più salvare**: ciò che la
mossa aveva aggiunto è ancora lì, e un secondo tentativo invierebbe "abbiamo
chiuso la tua richiesta" per un ticket rimasto aperto. Lo stesso vale dopo un
salvataggio fallito, compresa una gara persa.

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

Usa `ChangeTracker.Clear()` e rileggi l'entità, oppure prendi un nuovo contesto.
Anche `SaveChangesAsync` di un contesto bloccato genera
`InvalidOperationException`. Non staccare le entry a mano: staccarle
tutte toglie anche il blocco. Un contesto restituito a un pool riparte pulito.

## Trigger, e perché conta l'ordine

Il tuo codice non può conoscere le transizioni che qualcuno ha disegnato, quindi
segnala cosa è successo, e l'amministratore decide quale transizione risponde. Un
trigger non chiede `who`: ha deciso il tuo codice. Chi può far segnalare un
trigger al tuo codice supera `who`, quindi segnalalo dalla ricezione della posta
o da un job, non da una route che chiunque può chiamare. Le condizioni si
applicano comunque. Tra diverse transizioni da uno stato che rispondono allo
stesso trigger, viene fatta la prima con le condizioni soddisfatte; una che non
si può controllare genera `Workflows.Broken` e ferma la ricerca. Un trigger che
il tipo non dichiara genera `InvalidOperationException`.

**Salva prima il fatto, poi rileggi l'entità e segnalalo.** Con un ticket letto
prima che la risposta fosse salvata, il trigger potrebbe non trovare nulla da
fare mentre un agente chiude il ticket, e la risposta resterebbe in un ticket
chiuso. Quando una transizione viene trovata e qualcuno muove prima il ticket, il
salvataggio risponde `Workflows.Changed`: ricomincia dalla lettura. Un job apre
`IAuditScope.RunAs`, come fa l'esempio.

Per qualcosa che succede dopo un certo tempo, come chiudere i ticket senza
risposta, un tuo job giornaliero segnala un trigger, e la transizione disegnata
ha una condizione come "ultima risposta, older than P14D".

## Bozze e pubblicazione

Un workflow ha una versione in vigore e, mentre qualcuno ci lavora, una bozza.
`IWorkflowManagement` e le route di `MapTasselliWorkflows` offrono le stesse
operazioni. Il servizio non fa autorizzazione: le route chiedono a
`IWorkflowAccess`, altro codice decide da sé.

- **Seed.** `SeedAsync` pubblica la versione 1 quando non ce n'è nessuna e
  altrimenti non fa nulla, anche quando due nodi la chiamano insieme. Passa la
  stessa validazione dell'editor. Una mossa senza un workflow pubblicato risponde
  `Workflows.NotConfigured`, quindi fai il seed quando crei il tenant.
- **Varianti.** Creare un workflow per una variante copia la versione in vigore
  del workflow senza variante, che continua a decidere finché la copia non è
  pubblicata. Una variante senza workflow proprio usa quello.
- **Le bozze** hanno una revisione. Una scrittura indica la revisione che ha
  letto, e una più vecchia riceve `Workflows.DraftChanged`. Una bozza con
  problemi viene salvata; non lo è solo ciò che non è un oggetto JSON, supera
  256 KiB, va oltre 32 livelli o ha Unicode non valido.
- **La pubblicazione** convalida la bozza la cui revisione è indicata nella
  richiesta, così viene pubblicato ciò che una persona ha guardato. Ogni problema
  ha un codice e il percorso JSON del punto. Ogni nodo segue la nuova versione
  alla mossa successiva: ogni mossa legge il numero con una query, e non serve
  nessun messaggio. Un processo tiene le definizioni che ha letto, fino a 4 MiB
  di JSON per tutti gli scope, e rilegge alla mossa successiva una che ha
  lasciato. Una senza uso da un'ora esce quando se ne aggiunge un'altra.
  `WhereAsync` ha bisogno solo degli stati, tenuti a parte, fino a 40 MiB di
  memoria.
- **Le versioni** non cambiano mai. Per tornare indietro, carica una vecchia
  versione nella bozza, aggiungi come ritirati gli stati pubblicati da allora e
  pubblica un nuovo numero.

C'è una sola versione in vigore, quindi una regola corretta è corretta per tutte
le entità.

### In una transazione tua

`IWorkflowManagement` fa il commit da sé. `IWorkflowWriter` ha `PublishAsync` e
`SeedAsync` con il tuo contesto come primo argomento, e scrive nella sua
transazione aperta, così una nuova azienda e il suo workflow sono salvati insieme
o per niente:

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

Controlla le stesse cose e, come `IWorkflowManagement`, non fa autorizzazione.

- **Serve una transazione**, da `Database.BeginTransaction` o
  `Database.UseTransaction`. Senza, in un `TransactionScope`, dopo
  `Database.EnlistTransaction` e su SQL Server con `MultipleActiveResultSets`
  genera `InvalidOperationException` prima di leggere qualunque cosa. Il contesto
  deve essere il database dello scope, altrimenti genera `Workflows.WrongStore`.
- **Le tue modifiche in sospeso sono salvate per prime**, come le salva
  `IWorkflows.SaveAsync`, quando la definizione ha superato i controlli. Restano
  tracciate e restano nella tua transazione, anche quando poi la pubblicazione è
  rifiutata. Quando `SeedAsync` restituisce false non ha salvato nulla, quindi
  salva prima del commit.
- **Una corsa persa è un errore**: `Workflows.DraftChanged` per una pubblicazione
  e `Workflows.Changed` per un seed. Una transazione serializable o snapshot può
  ricevere invece l'errore del database. Della pubblicazione non resta nulla, né
  nel contesto né nella transazione. Fai il rollback; la chiamata non si ripete
  mai da sola.
- **Per riprovare, parti da un nuovo contesto**, o chiama `ChangeTracker.Clear()`
  e rifai le tue modifiche. Dopo il rollback il vecchio contesto crede ancora
  salvate le tue righe, quindi un secondo tentativo pubblicherebbe il workflow
  senza di esse. Con una execution strategy che ritenta tutto questo va dentro il
  suo delegate, comprese le tue modifiche.
- **Le tue porte sono interrogate dentro la transazione**, prima che le modifiche
  in sospeso siano salvate: `IWorkflowRoles`, `IWorkflowVariants`,
  `IWorkflowCustomFields` e le opzioni lette a runtime. Una che legge in un
  contesto proprio non vede ciò di cui non hai fatto il commit, e una definizione
  che lo nomina riceve `Workflows.Invalid`. Salva quelle righe prima della
  chiamata e fai leggere la porta dallo stesso contesto, oppure fanne il commit
  prima.
- **La riga del workflow resta bloccata fino al tuo commit.** Un'altra sua
  pubblicazione aspetta, e così quella della prima versione di una variante, che
  blocca anche il workflow senza variante. Pubblica verso la fine della
  transazione, non chiamare altri sistemi dopo, e pubblica il workflow senza
  variante prima di quelli delle sue varianti.
- **Gli altri vedono la versione dopo il commit**; fino ad allora si muovono con
  quella vecchia. Il tuo contesto usa già la nuova. Dopo un rollback, o un
  rollback a un tuo savepoint, nessun nodo usa la versione mai esistita, e la
  pubblicazione successiva prende il suo numero.
- La voce di audit è nella stessa transazione.

## Stati che spariscono

**Uno stato pubblicato si ritira, non si elimina**: pubblicare una bozza senza di
esso è rifiutato con `Workflows.Problem.RemovedState`. Nulla entra in uno stato
ritirato, ma le sue transizioni funzionano ancora, così le sue entità possono
uscirne. Gli stati ritirati non contano per il limite.

- Un'entità in uno stato che il suo workflow non ha mostra la chiave come nome,
  non ha pulsanti e risponde `Workflows.OtherState`. `PlaceAsync` la ripara.
- Il primo workflow di una variante deve contenere gli stati del workflow senza
  variante, perché le sue entità vi si trovano.
- La variante sceglie le regole. Chi può cambiare la variante di un'entità decide
  quale workflow vale da lì in poi, quindi chiedi un permesso anche lì, come per
  una mossa.
- Quando il tuo codice cambia la variante di un'entità, chiama `PlaceAsync` nello
  stesso salvataggio se il nuovo workflow non ha lo stato. Fino ad allora decide
  il workflow della variante caricata.

Un rilascio può rimuovere un campo, il nome di un enum, un'azione o un permesso.
Una transizione che lo nomina riceve `Workflows.Broken`: è mostrata disabilitata
e senza messaggio, l'editor la segnala e le altre transizioni funzionano. Una
condizione non viene mai saltata perché non si riesce a leggerla. Quando la parte
mancante è in `who`, decidono prima le voci ancora controllabili, e solo chi
esse ammettono viene a sapere che è rotta.

## Chiedere le entità per significato

Nomi e stati cambiano, quindi il tuo codice chiede la categoria (to do, in
progress, done) o un mark:

```csharp
Expression<Func<Ticket, bool>> open = await workflows.WhereAsync<Ticket>(
    db, scope, state => state.Category != WorkflowCategory.Done, cancellationToken);
List<Ticket> tickets = await db.Tickets
    .Where(ticket => ticket.CompanyId == companyId)
    .Where(open)
    .ToListAsync(cancellationToken);
```

Il filtro riguarda solo variante e stato: **filtra tu per tenant**. Un'entità in
uno stato che il suo workflow non ha non corrisponde a nessun filtro.
`StatesAsync` restituisce gli stati nell'ordine dell'amministratore, con quelli
ritirati, per una board o un filtro.

## Tenant

Ogni chiamata indica il suo scope, e il contesto deve essere il database di
quello scope, altrimenti genera `Workflows.WrongStore`, un 500. Un host con un
solo database registra `AddTasselliSingleTenantDatabase`; uno con un
[database per tenant](/tasselli-dotnet/0.40.0/en/tenant-databases#a-database-per-tenant) mappa le
tabelle dei workflow e le entità nel contesto del tenant e chiama
`AddTasselliWorkflowStore` per esso.

Con l'[isolamento per riga](/tasselli-dotnet/0.40.0/en/tenant-isolation), chiama
`AddTasselliWorkflowStore` prima di `AddTasselliTenantRows`, e imposta la colonna
del tenant prima di `StartAsync`, perché lo scope viene letto da lì. Quando un
tenant se ne va, `RemoveScopeAsync` elimina i suoi workflow; le tue entità
spetta a te rimuoverle.

## Ogni altro salvataggio dell'entità

`HasWorkflowState` rende lo stato un token di concorrenza obbligatorio di al
massimo 64 caratteri. Quindi **ogni salvataggio di un ticket può ora incontrare
un conflitto**: correggere l'oggetto mentre qualcuno lo muove genera
`DbUpdateConcurrencyException`, a cui il gestore delle eccezioni risponde con un
500. Catturala dove salvi l'entità, come per qualsiasi token di concorrenza:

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

Un salvataggio che cambia lo stato senza `StartAsync`, una mossa, un trigger o
`PlaceAsync` genera `InvalidOperationException` e non salva nulla. Il controllo
avviene in `SaveChanges`: **non vede `ExecuteUpdate` né SQL.**

## Audit

Con l'[audit trail](/tasselli-dotnet/0.40.0/en/audit-trail) registrato:

- Ogni mossa, avvio e posizionamento aggiunge una voce dell'entità con gli stati,
  `workflow.transition`, `workflow.version` e cosa lo ha ammesso, per esempio
  `permission:helpdesk.tickets.close`. Una regola che protegge o esclude la
  proprietà dello stato vale anche per la transizione.
- Una mossa che ha superato delle condizioni con un motivo ha tre campi in più:
  `workflow.override` con i percorsi JSON delle condizioni non soddisfatte,
  `workflow.override-authority` con la voce di `override.who` che ha ammesso la
  persona, e `workflow.reason`. Quando lo stato è protetto, lo sono anche i
  percorsi e il motivo. Quando è escluso, i percorsi sono esclusi e il motivo è protetto, così
  non va perso e non è leggibile senza il diritto di rivelarlo. Entrambi
  richiedono un `ISecretProtector`; senza, il tipo non offre l'override.
- Un seed, una pubblicazione e `RemoveScopeAsync` scrivono una voce di tipo
  `tasselli.workflow`. Il tuo risolutore di partizione dell'audit riceve `Scope`,
  `Kind` e `Variant` come valori per queste voci.
- Per un seed e una pubblicazione quella voce ha `definition-sha256`, lo SHA-256
  della definizione come la conserva `workflow_versions`, in UTF-8. Confronta i
  due per vedere se qualcosa di diverso da una pubblicazione ha cambiato una
  versione. Il JSON con cui rispondono le route può essere scritto in modo
  diverso.
- Tutte richiedono un attore. Un job o un passo di onboarding apre
  `IAuditScope.RunAs`; senza, la chiamata fallisce.
- Il contesto deve mappare le tabelle dell'audit.
- Un'entità la cui chiave è creata dal database non ha una voce di workflow prima
  del primo salvataggio, solo quella catturata se è un record sottoposto ad
  audit.

Non c'è una tabella delle mosse. Senza audit trail, salva il `WorkflowMove` che
ricevi, e usa `Since` per conservare l'ora dell'ultima. Una definizione nomina
campi e ruoli, mai una persona; le notifiche, le mail e i webhook hanno la
cancellazione delle proprie funzioni.

Il meter `Tasselli.Workflows` conta `tasselli.workflows.recipients.skipped`, con
il tag `effect` (`notify` o `mail`).

## Route

`MapTasselliWorkflows(prefix, authorizationPolicy, rateLimitPolicy)` mappa
queste. Ogni route riceve `?scope=`, chiede `IWorkflowAccess.CanManageAsync` per
il tipo e risponde 404 `Workflows.NotFound` quando è rifiutata, come per un id
sconosciuto. Chi non può gestire nessun tipo nello scope lo riceve prima che il
database dello scope venga aperto. Le risposte usano l'envelope dei risultati di
Tasselli con `Cache-Control: no-store`.

| Route | Fa |
| --- | --- |
| `GET /kinds` (`&variant=`) | Cosa può offrire l'editor: campi con operatori, permessi, ruoli, mark, trigger, azioni, lingue, limiti, e se le condizioni si possono superare con un motivo |
| `GET /workflows`, `POST /workflows` `{kind, variant}` | Li elenca; ne crea uno per una variante, o restituisce quello che ha |
| `GET /workflows/{id}` | La versione in vigore, la bozza e i problemi di ciascuna |
| `PUT /workflows/{id}/draft` `{revision, definition}` | Salva la bozza |
| `DELETE /workflows/{id}/draft` (`&revision=`) | La scarta, e con essa un workflow mai pubblicato |
| `POST /workflows/{id}/publish` `{revision}` | Convalida e pubblica. La revisione è poi superiore di uno |
| `GET /workflows/{id}/versions`, `/{number}` | Le versioni precedenti |

La chiamata restituisce `WorkflowRoutes(Group, Publish)`. Aggiungi a `Publish`
ciò che serve a una pubblicazione: uno step-up, come nell'esempio, o una
[conferma dell'azione](/tasselli-dotnet/0.40.0/en/action-confirmation), per la quale
`WorkflowPublishInput.ResolveAsync` dà la revisione e il nome di ciò che viene
pubblicato. Ogni pubblicazione conserva una versione per sempre: dove disegnano i
tuoi clienti, `Publish.RequireRateLimiting` con una policy più stretta
sostituisce quella del gruppo per questa route.

## Limiti ed errori

| Limite | Valore |
| --- | --- |
| Workflow per ogni tipo e scope | 64, fino a 512 con `WorkflowOptions.MaximumWorkflows`; creazioni nello stesso istante possono superarlo |
| Stati, senza quelli ritirati | 64 |
| Transizioni | 256 |
| Lingue | 16 |
| Definizione | 256 KiB di JSON |
| Chiavi di stati, transizioni e campi | Da 1 a 64 lettere, cifre, `-` o `_` |
| Voci di `who`, e di `override.who` | 20 ciascuna |
| Condizioni di una transizione, livelli dei gruppi | 20, 3 |
| Opzioni nominate da una condizione | 256 |
| Caratteri di un valore guardati da `contains` | 4.000 |
| Effetti di una transizione | 10 |
| Destinatari disegnati in un `notify` | 20 |
| Persone raggiunte da un `notify` | 1.000 |
| Nomi e titoli, testi e messaggi | 160 e 1.000 caratteri |
| Un motivo | 1.000 caratteri |
| Persone di cui parla un webhook | 8 |

| Codice | Stato | Quando |
| --- | --- | --- |
| `Workflows.NotAllowed` | 403 | `who` o il permesso di un'azione rifiuta, o la transizione non esiste |
| `Workflows.OtherState` | 409 | La transizione non parte dallo stato attuale, o porta a uno ritirato |
| `Workflows.ConditionNotMet` | 409 | Con il messaggio dell'amministratore, mai un valore; `UnmetConditions` dell'eccezione dice di più |
| `Workflows.ReasonTooLong` | 422 | Il motivo ha più di 1.000 caratteri, solo per chi può superare le condizioni |
| `Workflows.Changed` | 409 | Un'altra richiesta ha cambiato prima l'entità, o il workflow di cui `IWorkflowWriter` fa il seed |
| `Workflows.Broken` | 409 | La definizione nomina qualcosa che l'applicazione non ha più, o l'audit trail non conserva il motivo di una mossa |
| `Workflows.NotConfigured` | 409 | Nessun workflow è pubblicato per il tipo in questo scope |
| `Workflows.DraftChanged` | 409 | La bozza ha un'altra revisione |
| `Workflows.Invalid` | 422 | La definizione ha problemi, elencati |
| `Workflows.InvalidRequest` | 400 | Una richiesta non si può leggere, o nomina una variante non offerta |
| `Workflows.LimitReached` | 409 | Troppi workflow |
| `Workflows.NotFound` | 404 | Nessun accesso, o workflow inesistente |
| `Workflows.WrongStore` | 500 | Il contesto non è il database dello scope |

`IWorkflows`, `IWorkflowManagement` e `IWorkflowWriter` generano
`WorkflowException` con il codice.
`UseTasselliExceptionHandler` risponde con lo stato indicato sopra.

## Note di aggiornamento

Per un host che aggiunge i workflow a un'entità esistente:

1. Mappa le tabelle con `ApplyTasselliWorkflows` e ogni stato con
   `HasWorkflowState`, e genera la migrazione con i tuoi strumenti EF. Aggiunge
   `workflows` e `workflow_versions`, e la colonna dello stato o i suoi vincoli.
2. Dai uno stato alle righe esistenti prima che qualcuno le muova. Una nuova
   colonna ha bisogno della chiave di uno stato come valore predefinito nella
   migrazione. Una colonna che conservava un enum come testo può restare, con i
   nomi come chiavi.
3. Fai il seed di un workflow per ogni tenant che hai già. Deve contenere ogni
   stato usato dalle tue righe: un'entità in un altro non ha pulsanti fino a
   `PlaceAsync`.
4. Sostituisci il codice che imposta lo stato con `MoveAsync`, `TriggerAsync` o
   `PlaceAsync`, e cerca `ExecuteUpdate` e SQL che lo impostano.
5. Cattura `DbUpdateConcurrencyException` negli altri tuoi salvataggi
   dell'entità.

## Cosa non c'è

- Impostare o assegnare un campo senza una tua azione.
- Il modulo di una transizione, e step-up o una seconda persona per una singola
  transizione.
- Timer: un tuo job segnala un trigger.
- Due stati indipendenti su un'entità, rami paralleli e sottoprocessi. Un'azione
  non può avviare una mossa: il codice che chiude le sottoattività di
  un'attività le muove da sé, nello stesso salvataggio.
- Una tabella di storico, un conteggio delle entità in ogni stato, e la prova di
  una bozza su un'entità prima di pubblicare.
- Il confronto tra due campi, e il nome di chi ha mosso in un testo.
- Una pagina di editor pronta. Questi pacchetti danno le route e la
  `WorkflowView` per le tue pagine.
