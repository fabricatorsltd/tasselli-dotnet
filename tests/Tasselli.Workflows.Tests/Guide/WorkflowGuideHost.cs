// The example host of docs/content/workflows.md, which copies it from here with a namespace of its own: change both together.
using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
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
using Tasselli.Workflows.AspNetCore;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests.Guide;

// The test of the example comes first and is not in the guide, which starts at TicketPriority. OnboardAsync is on its
// own under "In a transaction of yours".
public sealed class WorkflowGuideHostTests
{
    private static readonly Guid Anna = Guid.Parse(
        "0197f000-0000-7000-8000-000000000001"
    );
    private static readonly Guid Bruno = Guid.Parse(
        "0197f000-0000-7000-8000-000000000002"
    );

    private static readonly Guid Stranger = Guid.Parse(
        "0197f000-0000-7000-8000-000000000003"
    );

    [Fact]
    public void ACallerWithoutACompanySharesNoScope()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new ClaimsPrincipal(new ClaimsIdentity()).Company()
        );
    }

    [Fact]
    public async Task TheExampleSeedsMovesATicketAndShowsItsButtons()
    {
        DirectoryInfo directory = Directory.CreateTempSubdirectory(
            "tasselli-guide-"
        );
        try
        {
            await RunAsync(directory.FullName);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static async Task RunAsync(string directory)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = "Development" }
        );
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Configuration["KeysPath"] = Path.Combine(directory, "keys");
        builder
            .Services.AddAuthentication("test")
            .AddScheme<AuthenticationSchemeOptions, TestSignIn>("test", null);
        await using WebApplication app = HelpdeskApp.Build(
            builder,
            "Data Source="
                + Path.Combine(directory, "helpdesk.db")
                + ";Pooling=False"
        );
        IDbContextFactory<HelpdeskDb> databases =
            app.Services.GetRequiredService<IDbContextFactory<HelpdeskDb>>();
        await using (HelpdeskDb db = await databases.CreateDbContextAsync())
        {
            await db.Database.EnsureCreatedAsync();
            db.AddRange(
                new Agent { Id = Anna, CompanyId = "acme" },
                new Agent
                {
                    Id = Bruno,
                    CompanyId = "acme",
                    MayClose = true,
                },
                new Agent { Id = Stranger, CompanyId = "other" }
            );
            await db.SaveChangesAsync();
        }
        await app.StartAsync();
        await HelpdeskApp.SeedAsync(app.Services, "acme", default);
        await using (AsyncServiceScope scope = app.Services.CreateAsyncScope())
        {
            await OnboardAsync(
                scope.ServiceProvider.GetRequiredService<HelpdeskDb>(),
                scope.ServiceProvider.GetRequiredService<IWorkflowWriter>(),
                scope.ServiceProvider.GetRequiredService<IAuditScope>(),
                new Agent { Id = Guid.CreateVersion7(), CompanyId = "new" },
                await scope
                    .ServiceProvider.GetRequiredService<IWorkflowManagement>()
                    .VersionAsync(
                        "company:acme",
                        (
                            await scope
                                .ServiceProvider.GetRequiredService<IWorkflowManagement>()
                                .ListAsync("company:acme", default)
                        )[0].Id,
                        1,
                        default
                    ),
                default
            );
            Assert.Single(
                await scope
                    .ServiceProvider.GetRequiredService<IWorkflowManagement>()
                    .ListAsync("company:new", default)
            );
        }
        using HttpClient client = app.GetTestClient();

        client.DefaultRequestHeaders.Add("X-User", Anna.ToString());
        using HttpResponseMessage created = await client.PostAsJsonAsync(
            "/api/tickets",
            new NewTicket("Printer on fire", Anna)
        );
        Assert.Equal(HttpStatusCode.OK, created.StatusCode);
        Guid id = (await created.Content.ReadFromJsonAsync<JsonElement>())
            .GetProperty("id")
            .GetGuid();
        string ticket = "/api/tickets/" + id;
        using HttpResponseMessage foreign = await client.PostAsJsonAsync(
            "/api/tickets",
            new NewTicket("Printer on fire", Stranger)
        );
        Assert.Equal(HttpStatusCode.BadRequest, foreign.StatusCode);
        await using (HelpdeskDb db = await databases.CreateDbContextAsync())
        {
            // The address was confirmed.
            Ticket confirmed = await db.Tickets.SingleAsync();
            Assert.Null(confirmed.RequesterEmail);
            confirmed.RequesterEmail = "carla@example.test";
            await db.SaveChangesAsync();
        }

        // Bruno may close by permission, and Anna, the assignee, is told.
        client.DefaultRequestHeaders.Remove("X-User");
        client.DefaultRequestHeaders.Add("X-User", Bruno.ToString());
        JsonElement view = await client.GetFromJsonAsync<JsonElement>(
            ticket + "/workflow?lang=it"
        );
        Assert.Equal(
            "Nuovo",
            view.GetProperty("state").GetProperty("label").GetString()
        );
        Assert.Equal(
            ["wait True ", "close False Scrivi prima una soluzione."],
            Buttons(view)
        );

        using HttpResponseMessage refused = await client.PostAsJsonAsync(
            ticket + "/moves",
            new MoveTicket("close", null, null)
        );
        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        string refusal = await refused.Content.ReadAsStringAsync();
        Assert.Contains("Workflows.ConditionNotMet", refusal);
        // What is not met stays in the exception.
        Assert.DoesNotContain("not-empty", refusal);
        using HttpResponseMessage moved = await client.PostAsJsonAsync(
            ticket + "/moves",
            new MoveTicket("close", "Replaced the toner.", null)
        );
        Assert.Equal(HttpStatusCode.NoContent, moved.StatusCode);

        await using (HelpdeskDb db = await databases.CreateDbContextAsync())
        {
            Ticket stored = await db.Tickets.SingleAsync(t => t.Id == id);
            Assert.Equal(
                ("closed", false),
                (stored.State, stored.TimerRunning)
            );
            Assert.Equal(1, await db.Set<NotificationRecord>().CountAsync());
            Assert.Equal(1, await db.Set<MailOutboxRecord>().CountAsync());
            Assert.Equal(1, await db.Set<WebhookMessageRecord>().CountAsync());
            Assert.Equal(
                2,
                await db.Set<AuditEntryRecord>()
                    .CountAsync(entry => entry.EntityType == "ticket")
            );
        }

        client.DefaultRequestHeaders.Remove("X-User");
        client.DefaultRequestHeaders.Add("X-User", Anna.ToString());
        view = await client.GetFromJsonAsync<JsonElement>(ticket + "/workflow");
        Assert.Equal(["reopen True "], Buttons(view));

        await HelpdeskApp.CustomerAnsweredAsync(
            app.Services,
            "acme",
            id,
            default
        );
        using HttpResponseMessage renamed = await client.PutAsJsonAsync(
            ticket + "/subject",
            new RenameTicket("Printer still on fire")
        );
        Assert.Equal(HttpStatusCode.NoContent, renamed.StatusCode);
        view = await client.GetFromJsonAsync<JsonElement>(ticket + "/workflow");
        Assert.Equal(
            "new",
            view.GetProperty("state").GetProperty("key").GetString()
        );

        client.DefaultRequestHeaders.Add("X-Role", "admin");
        using HttpResponseMessage kinds = await client.GetAsync(
            "/api/workflow-editor/kinds?scope=company:acme"
        );
        Assert.Equal(HttpStatusCode.OK, kinds.StatusCode);
        // Disposal does not wait for the workers of the host, and one that still
        // runs makes the files again while the folder is deleted.
        await app.StopAsync();
    }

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

    private static string[] Buttons(JsonElement view) =>
        [
            .. view.GetProperty("transitions")
                .EnumerateArray()
                .Select(button =>
                    button.GetProperty("key").GetString()
                    + " "
                    + button.GetProperty("allowed").GetBoolean()
                    + " "
                    + button.GetProperty("message").GetString()
                ),
        ];

    // Stands for the session of the host: every caller works for acme.
    private sealed class TestSignIn(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder
    )
        : AuthenticationHandler<AuthenticationSchemeOptions>(
            options,
            logger,
            encoder
        )
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            List<System.Security.Claims.Claim> claims =
            [
                new(
                    ClaimTypes.NameIdentifier,
                    Request.Headers["X-User"].ToString()
                ),
                new("company", "acme"),
            ];
            if (Request.Headers.ContainsKey("X-Role"))
            {
                claims.Add(new(ClaimTypes.Role, "admin"));
            }
            return Task.FromResult(
                AuthenticateResult.Success(
                    new Microsoft.AspNetCore.Authentication.AuthenticationTicket(
                        new ClaimsPrincipal(new ClaimsIdentity(claims, "test")),
                        "test"
                    )
                )
            );
        }
    }
}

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
