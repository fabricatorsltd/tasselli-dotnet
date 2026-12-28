using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Notifications;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Integrations.Tests;
using Tasselli.Kernel.Security.Authorization;
using Tasselli.Tenancy;
using Tasselli.Testing;
using Tasselli.Workflows.EntityFrameworkCore;

namespace Tasselli.Workflows.Tests;

// What a test changes in the host.
internal sealed record HelpdeskSetup
{
    public bool Server { get; init; }

    public bool Pooled { get; init; }

    public bool Seed { get; init; } = true;

    // Before AddTasselliWorkflowStore.
    public Action<IServiceCollection>? Before { get; init; }

    public Action<IServiceCollection>? After { get; init; }

    public Action<WorkflowKindBuilder<Ticket>>? Ticket { get; init; }

    // More kinds.
    public Action<WorkflowsBuilder>? Kinds { get; init; }

    public Action<WorkflowOptions>? Options { get; init; }
}

// A started host with tickets in one SQLite file or in one database of the test server.
internal sealed class HelpdeskHost<TContext> : IAsyncDisposable
    where TContext : HelpdeskDb
{
    private readonly string? _file;
    private readonly IHost _host;

    public ManualClock Clock { get; } = new();

    public ConcurrentQueue<string> Commands { get; } = new();

    public LogLines Logs { get; } = new();

    public TestRoles Roles { get; } = new();

    public TestFields Fields { get; } = new();

    public TestEffects Effects { get; } = new();

    public IServiceProvider Services => _host.Services;

    private HelpdeskHost(HelpdeskSetup setup)
    {
        string connection;
        if (setup.Server)
        {
            connection = TestServer.ConnectionString(
                TestServer.NewDatabase("workflows")
            );
        }
        else
        {
            _file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-workflows-" + Guid.NewGuid().ToString("N") + ".db"
            );
            connection = "Data Source=" + _file + ";Pooling=False";
        }
        void Use(DbContextOptionsBuilder options)
        {
            if (setup.Server)
            {
                TestServer.UseConnection(options, connection);
            }
            else
            {
                options.UseSqlite(connection);
            }
            options.LogTo(
                (id, _) => id == RelationalEventId.CommandExecuting,
                data => Commands.Enqueue(data.ToString())
            );
        }
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        IServiceCollection services = builder.Services;
        services.AddLogging(logging => logging.AddProvider(Logs));
        services.AddSingleton<TimeProvider>(Clock);
        if (setup.Pooled)
        {
            services.AddPooledDbContextFactory<TContext>(Use, poolSize: 1);
        }
        else
        {
            services.AddDbContextFactory<TContext>(Use);
        }
        services.AddTasselliSingleTenantDatabase<TContext>();
        Helpdesk.AddPermissions(services, Roles);
        services.AddSingleton<IWorkflowRoles>(Roles);
        services.AddSingleton<IWorkflowCustomFields>(Fields);
        services.AddSingleton<IWorkflowEffects>(Effects);
        services.AddTasselliWorkflows(
            workflows =>
            {
                Helpdesk.Declare(workflows, setup.Ticket);
                setup.Kinds?.Invoke(workflows);
            },
            setup.Options
        );
        setup.Before?.Invoke(services);
        services.AddTasselliWorkflowStore<TContext>();
        setup.After?.Invoke(services);
        _host = builder.Build();
    }

    public static async Task<HelpdeskHost<TContext>> CreateAsync(
        HelpdeskSetup? setup = null
    )
    {
        setup ??= new HelpdeskSetup();
        var host = new HelpdeskHost<TContext>(setup);
        try
        {
            await using (TContext db = host.Context())
            {
                await db.Database.EnsureCreatedAsync();
            }
            host.Commands.Clear();
            await host._host.StartAsync();
            Assert.Empty(host.Commands);
            if (setup.Seed)
            {
                Assert.True(await host.SeedAsync(Helpdesk.Definition()));
            }
            return host;
        }
        catch
        {
            await host.DisposeAsync();
            throw;
        }
    }

    public TContext Context() =>
        Services
            .GetRequiredService<IDbContextFactory<TContext>>()
            .CreateDbContext();

    public Task<bool> SeedAsync(
        string definition,
        string? variant = null,
        string scope = Helpdesk.Scope,
        string kind = "ticket"
    ) =>
        WithManagementAsync(management =>
            management.SeedAsync(
                scope,
                kind,
                variant,
                JsonDocument.Parse(definition).RootElement,
                default
            )
        );

    public async Task<T> WithManagementAsync<T>(
        Func<IWorkflowManagement, Task<T>> work
    )
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        return await work(
            scope.ServiceProvider.GetRequiredService<IWorkflowManagement>()
        );
    }

    // What publishing will do: a version with the next number, or with a given one.
    public async Task PublishAsync(
        string definition,
        int number,
        string? variant = null
    )
    {
        await using TContext db = Context();
        string hash = WorkflowRecord.Hash(
            Helpdesk.Scope,
            "ticket",
            variant ?? ""
        );
        WorkflowRecord row = await db.Set<WorkflowRecord>()
            .SingleAsync(item => item.KeyHash == hash);
        await db.Set<WorkflowVersionRecord>()
            .Where(item => item.WorkflowId == row.Id && item.Number == number)
            .ExecuteDeleteAsync();
        db.Add(
            new WorkflowVersionRecord
            {
                Id = Guid.NewGuid(),
                WorkflowId = row.Id,
                Number = number,
                Definition = definition,
            }
        );
        row.Version = number;
        await db.SaveChangesAsync();
    }

    // The services of one request.
    public async Task WorkAsync(Func<IWorkflows, Task> work)
    {
        await using AsyncServiceScope scope = Services.CreateAsyncScope();
        await work(scope.ServiceProvider.GetRequiredService<IWorkflows>());
    }

    // A ticket that is stored in a state.
    public async Task<Guid> TicketAsync(
        string state = "new",
        Action<Ticket>? change = null
    )
    {
        Ticket ticket = new() { CompanyId = Helpdesk.Company };
        change?.Invoke(ticket);
        await WorkAsync(async workflows =>
        {
            await using TContext db = Context();
            db.Add(ticket);
            await workflows.PlaceAsync(
                db,
                ticket,
                state,
                Helpdesk.Job,
                default
            );
            await workflows.SaveAsync(db, default);
        });
        Effects.Moves.Clear();
        return ticket.Id;
    }

    public async Task<Ticket> StoredAsync(Guid id)
    {
        await using TContext db = Context();
        return await db.Set<Ticket>()
            .IgnoreQueryFilters()
            .AsNoTracking()
            .SingleAsync(ticket => ticket.Id == id);
    }

    public async Task<string[]> NotesAsync()
    {
        await using TContext db = Context();
        return await db.Set<Note>()
            .IgnoreQueryFilters()
            .OrderBy(note => note.Place)
            .Select(note => note.Text)
            .ToArrayAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await _host.StopAsync();
        await using (TContext db = Context())
        {
            await db.Database.EnsureDeletedAsync();
        }
        _host.Dispose();
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }
}

internal static class Helpdesk
{
    public const string Company = "acme";
    public const string Scope = "company:acme";
    public const string Close = "helpdesk.tickets.close";
    public const string Refund = "orders.refund";

    public static readonly PermissionActor Anna = WorkflowFixture.Human(
        WorkflowFixture.Anna
    );
    public static readonly PermissionActor Bruno = WorkflowFixture.Human(
        WorkflowFixture.Bruno
    );
    public static readonly PermissionActor Job = new(
        "helpdesk",
        "mail-reader",
        PermissionActorKind.Workload
    );

    public static void AddPermissions(
        IServiceCollection services,
        TestRoles roles
    )
    {
        services.AddSingleton(
            new PermissionCatalog([
                new(Close, "helpdesk", "Close tickets"),
                new(Refund, "orders", "Refund orders"),
            ])
        );
        services.AddSingleton<IPermissionAuthorizer>(roles);
        services.AddScoped<PermissionChecker>();
    }

    public static void Declare(
        WorkflowsBuilder workflows,
        Action<WorkflowKindBuilder<Ticket>>? more = null
    )
    {
        workflows.Kind<Ticket>("ticket", ticket =>
        {
            ticket
                .State(t => t.State)
                .Scope(t => "company:" + t.CompanyId)
                .Variant(t => t.TypeKey)
                .Since(t => t.StateSince)
                .Field("subject", t => t.Subject)
                .Field("resolution", t => t.Resolution)
                .Field("priority", t => t.Priority)
                .Field(
                    "category",
                    t => t.CategoryId,
                    field =>
                        field.Options(
                            (_, scope, _) =>
                                ValueTask.FromResult<
                                    IReadOnlyList<WorkflowOption>
                                >([new("printers", "Printers of " + scope)])
                        )
                )
                .Person("assignee", t => Person(t.AssigneeId))
                .People("team", async (t, db, cancellationToken) =>
                    await db.Set<TeamMember>()
                        .Where(member => member.TeamId == t.TeamId)
                        .Select(member => new AuthenticationSubject(
                            "helpdesk",
                            member.UserId
                        ))
                        .ToListAsync(cancellationToken)
                )
                .Address("requester", t => t.RequesterEmail)
                .Computed(
                    "subtasks",
                    WorkflowFieldType.Number,
                    async (t, db, cancellationToken) =>
                        await db.Set<Ticket>()
                            .CountAsync(
                                child =>
                                    child.ParentId == t.Id
                                    && child.State != "closed",
                                cancellationToken
                            )
                )
                .Permission(Close)
                .Mark("won", "The deal was won")
                .Trigger("answered", "The customer answered")
                .Action<TakeTicket>("take", "Assign to Bruno", action =>
                    action.Unrestricted()
                )
                .Action<RefundOrder>("refund", "Refund the order", action =>
                    action.Requires(Refund)
                )
                .Action<Script>("script", "What the test says", action =>
                    action.Unrestricted()
                );
            more?.Invoke(ticket);
        });
        workflows.Kind<Order>("order", order =>
            order.State(o => o.State).Scope(_ => Scope)
        );
    }

    // new -> waiting -> closed, and back; what the tests need goes in more transitions.
    public static string Definition(string more = "", string start = "new") =>
        $$"""
            {
              "languages": ["en", "it"],
              "start": { "to": "{{start}}" },
              "states": [
                { "key": "new", "label": { "en": "New", "it": "Nuovo" }, "category": "to-do" },
                { "key": "waiting", "label": { "en": "Waiting" }, "category": "in-progress" },
                { "key": "closed", "label": { "en": "Closed", "it": "Chiuso" }, "category": "done", "marks": ["won"] },
                { "key": "old", "label": { "en": "Old" }, "category": "done", "retired": true }
              ],
              "transitions": [
                { "key": "wait", "from": ["new"], "to": "waiting", "label": { "en": "Wait" }, "who": [{ "everyone": true }] },
                { "key": "close", "from": ["new", "waiting"], "to": "closed", "label": { "en": "Close", "it": "Chiudi" },
                  "who": [{ "permission": "helpdesk.tickets.close" }, { "person": "assignee" }],
                  "when": { "all": [{ "field": "resolution", "is": "not-empty" }, { "field": "subtasks", "is": "equal", "value": 0 }] },
                  "message": { "en": "Write a resolution first.", "it": "Scrivi prima una soluzione." },
                  "then": [{{Mail("Closed: {subject}")}}] },
                { "key": "reopen", "from": ["waiting", "closed"], "to": "new", "label": { "en": "Reopen" }, "trigger": "answered" },
                { "key": "leave", "from": ["old"], "to": "new", "label": { "en": "Leave" }, "who": [{ "everyone": true }] }
                {{(more.Length > 0 ? "," + more : "")}}
              ]
            }
            """;

    // A transition from new to waiting.
    public static string Go(
        string then,
        string who = """{ "everyone": true }""",
        string when = "",
        string key = "go"
    ) =>
        $$"""
            { "key": "{{key}}", "from": ["new"], "to": "waiting", "label": { "en": "Go" },
              "who": [{{who}}], {{when}} "then": [{{then}}] }
            """;

    public static string Mail(string title) =>
        $$"""
            { "mail": { "to": "requester", "title": { "en": "{{title}}" }, "text": { "en": "{move.from} {move.to}" } } }
            """;

    public static AuthenticationSubject? Person(Guid? id) =>
        id is { } user ? WorkflowFixture.Person(user) : null;
}

// Assigns the ticket to Bruno.
internal sealed class TakeTicket : IWorkflowAction<Ticket>
{
    public Task RunAsync(
        WorkflowActionContext<Ticket> context,
        CancellationToken cancellationToken
    )
    {
        context.Entity.AssigneeId = WorkflowFixture.Bruno;
        context.Entity.Subject = "Taken";
        return Task.CompletedTask;
    }
}

internal sealed class RefundOrder : IWorkflowAction<Ticket>
{
    public Task RunAsync(
        WorkflowActionContext<Ticket> context,
        CancellationToken cancellationToken
    )
    {
        context.Db.Add(
            new Note { CompanyId = context.Entity.CompanyId, Text = "refund" }
        );
        return Task.CompletedTask;
    }
}

// Code that a test gives.
internal sealed class Script(ScriptBody body) : IWorkflowAction<Ticket>
{
    public Task RunAsync(
        WorkflowActionContext<Ticket> context,
        CancellationToken cancellationToken
    ) => body.Run(context);
}

internal sealed record ScriptBody(
    Func<WorkflowActionContext<Ticket>, Task> Run
);

// Who has what: permissions and roles in one set, for the actors in it.
internal sealed class TestRoles : IWorkflowRoles, IPermissionAuthorizer
{
    public HashSet<(string Subject, string What)> Held { get; } = [];

    public ConcurrentQueue<PermissionResource?> Asked { get; } = new();

    public Task<IReadOnlyList<WorkflowOption>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    ) => Task.FromResult<IReadOnlyList<WorkflowOption>>([new("lead", "Lead")]);

    public Task<bool> HasAsync(
        string scope,
        PermissionActor actor,
        string role,
        PermissionResource entity,
        CancellationToken cancellationToken
    ) => Task.FromResult(Held.Contains((actor.Subject, role)));

    public Task<bool> IsGrantedAsync(
        PermissionRequest request,
        CancellationToken cancellationToken = default
    )
    {
        Asked.Enqueue(request.Resource);
        return Task.FromResult(
            Held.Contains((request.Actor.Subject, request.Permission.Id))
        );
    }
}

internal sealed class TestFields : IWorkflowCustomFields
{
    public List<WorkflowField> Declared { get; } =
    [
        new("size", "Size", WorkflowFieldType.Number),
        new("friend", "Friend", WorkflowFieldType.Person),
    ];

    public Dictionary<string, object?> Values { get; } = [];

    public Task<IReadOnlyList<WorkflowField>> ListAsync(
        string kind,
        string scope,
        string? variant,
        CancellationToken cancellationToken
    ) => Task.FromResult<IReadOnlyList<WorkflowField>>([.. Declared]);

    public Task<IReadOnlyDictionary<string, object?>> ReadAsync(
        DbContext db,
        string kind,
        object entity,
        IReadOnlySet<string> keys,
        CancellationToken cancellationToken
    ) => Task.FromResult<IReadOnlyDictionary<string, object?>>(Values);
}

// Stands for the notifications, mails and webhooks: each effect is a row of the same save.
internal sealed class TestEffects : IWorkflowEffects
{
    public ConcurrentQueue<WorkflowMove> Moves { get; } = new();

    public Exception? Failure { get; set; }

    public WorkflowKindInfo Offer(WorkflowKind kind, IModel model) =>
        kind.Info with
        {
            Notifications = true,
            Mail = true,
            Overrides = true,
        };

    public Task WriteAsync(
        WorkflowRun run,
        WorkflowEffect effect,
        CancellationToken cancellationToken
    )
    {
        (WorkflowTemplate title, string to) = effect switch
        {
            WorkflowMail mail => (
                mail.Title,
                run.Values.Current(mail.To) is { IsEmpty: false } address
                    ? address.AsText
                    : "nobody"
            ),
            WorkflowNotify notify => (
                notify.Title,
                string.Join(
                    ',',
                    notify.To.Select(item =>
                        run.Values.Current(item.Key)
                            is { IsEmpty: false } people
                            ? people.AsPeople[0].UserId.ToString()[^1..]
                            : "nobody"
                    )
                )
            ),
            _ => throw new InvalidOperationException(),
        };
        run.Db.Add(
            new Note
            {
                CompanyId = ((Ticket)run.Entry.Entity).CompanyId,
                Text =
                    to
                    + ": "
                    + title.Fill("en", InboxFormatLimits.Title, run.Texts),
            }
        );
        return Failure is null ? Task.CompletedTask : throw Failure;
    }

    public Task MovedAsync(WorkflowRun run, CancellationToken cancellationToken)
    {
        Moves.Enqueue(run.Move);
        return Task.CompletedTask;
    }
}

internal sealed class LogLines : ILoggerProvider, ILogger
{
    public ConcurrentQueue<string> Lines { get; } = new();

    public ILogger CreateLogger(string categoryName) => this;

    public IDisposable? BeginScope<TState>(TState state)
        where TState : notnull => null;

    public bool IsEnabled(LogLevel logLevel) => true;

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter
    )
    {
        ArgumentNullException.ThrowIfNull(formatter);
        Lines.Enqueue(formatter(state, exception));
    }

    public void Dispose() { }
}
