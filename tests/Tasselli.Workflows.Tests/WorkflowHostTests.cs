using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Tasselli.Integrations.Tests;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Rows;
using Tasselli.Workflows.EntityFrameworkCore;
using static Tasselli.Workflows.Tests.Helpdesk;

namespace Tasselli.Workflows.Tests;

// The registration, the start check and the databases of the tenants.
public sealed class WorkflowHostTests
{
    // Another tenant's scope, and one that nobody has.
    private static readonly string[] Foreign = ["company:b", "company:unknown"];

    [Fact]
    public async Task Start_refuses_a_model_that_lacks_the_state_or_the_tables()
    {
        Assert.Contains(
            "HasWorkflowState for State",
            await StartErrorAsync<NoTokenDb>(),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "ApplyTasselliWorkflows",
            await StartErrorAsync<NoTablesDb>(),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "ticket, order",
            await StartErrorAsync<EmptyDb>(),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "PermissionCatalog",
            await StartErrorAsync<MainDb>(ticket =>
                ticket.Permission("helpdesk.typo")
            ),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "AddTasselliAuthorization",
            await StartErrorAsync<MainDb>(permissions: false),
            StringComparison.Ordinal
        );
        Assert.Contains(
            "names Label, which is not a column",
            await StartErrorAsync<LabelDb>(kinds: workflows =>
                workflows.Kind<Labelled>("labelled", kind =>
                    kind.State(row => row.State)
                        .Scope(_ => Scope)
                        .Field("label", row => row.Label)
                )
            ),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task Start_warns_about_a_kind_without_a_row_version()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync();
        Assert.Contains(host.Logs.Lines, line =>
            line.StartsWith(
                "The entity of the workflow kind ticket has no row version",
                StringComparison.Ordinal
            )
        );
    }

    // Outside a tenant the context of a tenant database cannot be built.
    [Fact]
    public async Task A_context_that_cannot_be_built_is_checked_when_used()
    {
        using IHost host = Build<MainDb>(services =>
            services.AddSingleton<IDbContextFactory<MainDb>>(new NoContexts())
        );
        await host.StartAsync();
        await host.StopAsync();
    }

    [Fact]
    public void A_wrong_declaration_is_refused()
    {
        const string foreign = "something else than a property";
        const string untyped = "a type that no condition reads";
        const string key = "twice, or it is not";
        const string action = "either Requires or Unrestricted";
        DeclareTicket(_ => { });
        Refuse("needs State and Scope", _ => { }, whole: false);
        Refuse(
            "needs State and Scope",
            kind => kind.State(t => t.State),
            whole: false
        );
        Refuse(
            "needs State and Scope",
            kind => kind.Scope(t => t.CompanyId),
            whole: false
        );
        Refuse(foreign, kind => kind.State(t => t.Parent!.State));
        Refuse(foreign, kind => kind.Field("parent", t => t.Parent!.Subject));
        Refuse(foreign, kind => kind.Field("length", t => t.Subject.Length));
        Refuse("needs a DateTimeOffset", kind => kind.Since(t => t.ClosedAt));
        Refuse(untyped, kind => kind.Field("parent", t => t.Parent));
        Refuse(untyped, kind => kind.Field("score", t => t.Score));
        Refuse(untyped, kind => kind.Field("channels", t => t.Channels));
        Refuse(untyped, kind =>
            kind.Field(
                "priority",
                t => t.Priority,
                field => field.Options([new("Urgent", "Urgent")])
            )
        );
        Refuse(key, kind => kind.Field("no key", t => t.Subject));
        Refuse(key, kind =>
            kind.Field("a", t => t.Subject).Field("a", t => t.State)
        );
        Refuse("is a person or an address", kind =>
            kind.Computed("person", WorkflowFieldType.Person, (_, _, _) =>
                ValueTask.FromResult<object?>(null)
            )
        );
        Refuse(action, kind =>
            kind.Action<TakeTicket>("take", "Take", _ => { })
        );
        Refuse(action, kind =>
            kind.Action<TakeTicket>("take", "Take", item =>
                item.Requires(Close).Unrestricted()
            )
        );
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliWorkflows(workflows =>
            {
                Declare(workflows);
                Declare(workflows);
            })
        );
        Assert.Throws<InvalidOperationException>(() =>
            new ServiceCollection().AddTasselliWorkflowStore<MainDb>()
        );
    }

    [Fact]
    public void The_type_of_a_field_comes_from_its_property()
    {
        var builder = new WorkflowsBuilder();
        builder.Kind<Shapes>("shapes", kind =>
            kind.State(row => row.State)
                .Scope(_ => Scope)
                .Field("text", row => row.State)
                .Field("guid", row => row.Guid)
                .Field("number", row => row.Number)
                .Field("yes", row => row.Yes)
                .Field("day", row => row.Day)
                .Field("time", row => row.Time)
                .Field("choice", row => row.Priority)
                .Field(
                    "number-choice",
                    row => row.Number,
                    field => field.Options([new("1", "One")])
                )
                .Field("choices", row => row.Priorities)
                .Field(
                    "tags",
                    row => row.Tags,
                    field => field.Options([new("red", "Red")])
                )
        );
        WorkflowKindInfo info = builder.Kinds[0].Info;
        Assert.Equal(
            [
                WorkflowFieldType.Text,
                WorkflowFieldType.Text,
                WorkflowFieldType.Number,
                WorkflowFieldType.YesNo,
                WorkflowFieldType.Date,
                WorkflowFieldType.Instant,
                WorkflowFieldType.Choice,
                WorkflowFieldType.Choice,
                WorkflowFieldType.Choices,
                WorkflowFieldType.Choices,
            ],
            info.Fields.Select(field => field.Type)
        );
        Assert.Equal(
            ["Low", "High"],
            info.Fields[6].Options.Select(option => option.Key)
        );
    }

    [Fact]
    public async Task The_rows_of_tenants_need_their_registration_last()
    {
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                HelpdeskHost<RowsDb>.CreateAsync(
                    new HelpdeskSetup
                    {
                        Before = services =>
                            services.AddTasselliTenantRows<RowsDb>(),
                    }
                )
            );
        Assert.Contains(
            "AddTasselliTenantRows",
            error.Message,
            StringComparison.Ordinal
        );
    }

    // The same kind in the databases of two tenants, with other rules in each.
    [Fact]
    public async Task Two_databases_have_workflows_of_their_own()
    {
        string[] files =
        [
            .. Enumerable
                .Range(0, 2)
                .Select(_ =>
                    Path.Combine(
                        Path.GetTempPath(),
                        "tasselli-workflows-"
                            + Guid.NewGuid().ToString("N")
                            + ".db"
                    )
                ),
        ];
        IServiceProvider? provider = null;
        MainDb Open(int index)
        {
            var options = new DbContextOptionsBuilder<MainDb>();
            options.UseSqlite("Data Source=" + files[index] + ";Pooling=False");
            options.AddInterceptors(
                provider!.GetRequiredService<WorkflowSaveInterceptor>()
            );
            return new MainDb(options.Options);
        }
        static short? Of(string scope) =>
            scope switch
            {
                "company:a" => 0,
                "company:b" => 1,
                _ => null,
            };
        var router = new FakeTenantRouter(0, 1)
        {
            Scope = Of,
            IndexOf = db =>
                ValueTask.FromResult<short?>(
                    (short)
                        Array.FindIndex(files, file =>
                            db.Database.GetConnectionString()!
                                .Contains(file, StringComparison.Ordinal)
                        )
                ),
            Open = (database, _, _) =>
                ValueTask.FromResult<DbContext>(Open(database.Index)),
        };
        using IHost host = Build<MainDb>(services =>
        {
            services.AddSingleton<ITenantDatabaseRouter>(router);
            services.AddSingleton<IDbContextFactory<MainDb>>(new NoContexts());
        });
        provider = host.Services;
        try
        {
            for (int index = 0; index < 2; index++)
            {
                await using MainDb db = Open(index);
                await db.Database.EnsureCreatedAsync();
            }
            await using AsyncServiceScope request = provider.CreateAsyncScope();
            IWorkflowManagement management =
                request.ServiceProvider.GetRequiredService<IWorkflowManagement>();
            IWorkflows workflows =
                request.ServiceProvider.GetRequiredService<IWorkflows>();
            foreach (
                (string tenant, string start) in new[]
                {
                    ("company:a", "new"),
                    ("company:b", "waiting"),
                }
            )
            {
                await management.SeedAsync(
                    tenant,
                    "ticket",
                    null,
                    JsonDocument.Parse(Plain(start)).RootElement,
                    default
                );
            }
            await using MainDb first = Open(0);
            await using MainDb second = Open(1);
            foreach (
                (MainDb db, string company, string start) in new[]
                {
                    (first, "a", "new"),
                    (second, "b", "waiting"),
                }
            )
            {
                var ticket = new Ticket { CompanyId = company };
                db.Add(ticket);
                Assert.Equal(
                    start,
                    (await workflows.StartAsync(db, ticket, Anna, default)).To
                );
                await workflows.SaveAsync(db, default);
            }

            // The context of a, and an entity or a scope of b.
            var wrong = new Ticket { CompanyId = "b" };
            first.Add(wrong);
            Assert.Equal(
                WorkflowErrors.WrongStore,
                await WorkflowScenarios.CodeAsync(() =>
                    workflows.StartAsync(first, wrong, Anna, default)
                )
            );
            Assert.Equal(
                WorkflowErrors.WrongStore,
                await WorkflowScenarios.CodeAsync(() =>
                    workflows.WhereAsync<Ticket>(
                        first,
                        "company:b",
                        _ => true,
                        default
                    )
                )
            );
            foreach (string scope in Foreign)
            {
                Assert.Equal(
                    WorkflowErrors.WrongStore,
                    await WorkflowScenarios.CodeAsync(() =>
                        workflows.StatesAsync<Ticket>(
                            first,
                            scope,
                            null,
                            null,
                            default
                        )
                    )
                );
            }
        }
        finally
        {
            foreach (string file in files)
            {
                File.Delete(file);
            }
        }
    }

    [Fact]
    public async Task A_context_without_the_check_of_the_saves_is_refused()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync();
        await using var db = new MainDb(
            new DbContextOptionsBuilder<MainDb>()
                .UseSqlite("Data Source=:memory:")
                .Options
        );
        var ticket = new Ticket { CompanyId = Company };
        db.Add(ticket);
        await host.WorkAsync(async workflows =>
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.StartAsync(db, ticket, Anna, default)
            );
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                workflows.SaveAsync(db, default)
            );
        });
    }

    // Without the registration the same model saves any state, and no service is there.
    [Fact]
    public async Task Nothing_registered_changes_nothing()
    {
        var services = new ServiceCollection();
        string file = Path.Combine(
            Path.GetTempPath(),
            "tasselli-workflows-" + Guid.NewGuid().ToString("N") + ".db"
        );
        services.AddDbContextFactory<MainDb>(options =>
            options.UseSqlite("Data Source=" + file + ";Pooling=False")
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Null(provider.GetService<IWorkflows>());
        Assert.Null(provider.GetService<IWorkflowManagement>());
        try
        {
            await using MainDb db = provider
                .GetRequiredService<IDbContextFactory<MainDb>>()
                .CreateDbContext();
            await db.Database.EnsureCreatedAsync();
            db.Add(new Ticket { State = "any" });
            await db.SaveChangesAsync();
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public async Task A_new_tenant_has_no_workflow()
    {
        await using HelpdeskHost<MainDb> host =
            await HelpdeskHost<MainDb>.CreateAsync(
                new HelpdeskSetup { Seed = false }
            );
        await host.WorkAsync(async workflows =>
        {
            await using MainDb db = host.Context();
            var ticket = new Ticket { CompanyId = Company };
            db.Add(ticket);
            Func<Task>[] calls =
            [
                () => workflows.StartAsync(db, ticket, Anna, default),
                () =>
                    workflows.WhereAsync<Ticket>(db, Scope, _ => true, default),
                () =>
                    workflows.StatesAsync<Ticket>(
                        db,
                        Scope,
                        null,
                        null,
                        default
                    ),
            ];
            foreach (Func<Task> call in calls)
            {
                Assert.Equal(
                    WorkflowErrors.NotConfigured,
                    await WorkflowScenarios.CodeAsync(call)
                );
            }
        });
    }

    // Without the effects of the tests: what is not there yet is not offered.
    private static string Plain(string start) =>
        Definition(start: start)
            .Replace(Mail("Closed: {subject}"), "", StringComparison.Ordinal);

    private static void Refuse(
        string message,
        Action<WorkflowKindBuilder<Ticket>> declare,
        bool whole = true
    ) =>
        Assert.Contains(
            message,
            Assert
                .Throws<InvalidOperationException>(() =>
                    DeclareTicket(declare, whole)
                )
                .Message,
            StringComparison.Ordinal
        );

    // With a state and a scope, so that nothing but the declaration of the test is wrong.
    private static void DeclareTicket(
        Action<WorkflowKindBuilder<Ticket>> declare,
        bool whole = true
    ) =>
        new ServiceCollection().AddTasselliWorkflows(workflows =>
            workflows.Kind<Ticket>("ticket", kind =>
            {
                if (whole)
                {
                    kind.State(t => t.State).Scope(t => t.CompanyId);
                }
                declare(kind);
            })
        );

    private static IHost Build<TContext>(
        Action<IServiceCollection> configure,
        Action<WorkflowKindBuilder<Ticket>>? ticket = null,
        Action<WorkflowsBuilder>? kinds = null,
        bool permissions = true
    )
        where TContext : DbContext
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new HostApplicationBuilderSettings()
        );
        builder.Services.AddLogging();
        configure(builder.Services);
        builder.Services.AddTasselliSingleTenantDatabase<TContext>();
        if (permissions)
        {
            AddPermissions(builder.Services, new TestRoles());
        }
        builder.Services.AddTasselliWorkflows(
            kinds ?? (workflows => Declare(workflows, ticket))
        );
        builder.Services.AddTasselliWorkflowStore<TContext>();
        return builder.Build();
    }

    private static async Task<string> StartErrorAsync<TContext>(
        Action<WorkflowKindBuilder<Ticket>>? ticket = null,
        Action<WorkflowsBuilder>? kinds = null,
        bool permissions = true
    )
        where TContext : DbContext
    {
        using IHost host = Build<TContext>(
            services =>
                services.AddDbContextFactory<TContext>(options =>
                    options.UseSqlite("Data Source=:memory:")
                ),
            ticket,
            kinds,
            permissions
        );
        return (
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.StartAsync()
            )
        ).Message;
    }

    private sealed class NoContexts : IDbContextFactory<MainDb>
    {
        public MainDb CreateDbContext() =>
            throw new Application.Scoping.TenantRequiredException();
    }

    private sealed class Shapes
    {
        public string State { get; set; } = "";
        public Guid? Guid { get; set; }
        public decimal? Number { get; set; }
        public bool Yes { get; set; }
        public DateOnly? Day { get; set; }
        public DateTime Time { get; set; }
        public TicketPriority? Priority { get; set; }
        public List<TicketPriority> Priorities { get; set; } = [];
        public string[] Tags { get; set; } = [];
    }
}

internal sealed class Labelled
{
    public Guid Id { get; set; }
    public string State { get; set; } = "";
    public string Label => "[" + State + "]";
}

internal sealed class LabelDb(DbContextOptions<LabelDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder
            .ApplyTasselliWorkflows()
            .Entity<Labelled>()
            .HasWorkflowState(row => row.State);
}
