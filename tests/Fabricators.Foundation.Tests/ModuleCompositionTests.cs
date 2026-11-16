using System.Net;
using Fabricators.Infrastructure.Persistence;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class ModuleCompositionTests
{
    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("bad\nname")]
    public void Invalid_names_fail_before_registration(string name)
    {
        var services = new ServiceCollection();
        Assert.Throws<ArgumentException>(() =>
            services.AddModules(
                new ConfigurationBuilder().Build(),
                new TestModule(name)
            )
        );
        Assert.Empty(services);
    }

    [Fact]
    public async Task Manual_module_registration_can_still_map()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<IModule>(new TestModule("Manual"));
        await using WebApplication app = builder.Build();
        app.MapModules();
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        Assert.Equal(
            "Manual",
            await client.GetStringAsync(new Uri("/manual", UriKind.Relative))
        );
    }

    [Fact]
    public async Task Composed_host_reuses_its_module_order_between_route_groups()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        var module = new TestModule("Shared");
        builder.Services.AddModules(builder.Configuration, module);
        module.DependencyReads = 0;
        await using WebApplication app = builder.Build();
        app.MapGroup("/first").MapModules();
        app.MapGroup("/second").MapModules();
        Assert.Equal(1, module.DependencyReads);
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        Assert.Equal(
            "Shared",
            await client.GetStringAsync(
                new Uri("/first/shared", UriKind.Relative)
            )
        );
        Assert.Equal(
            "Shared",
            await client.GetStringAsync(
                new Uri("/second/shared", UriKind.Relative)
            )
        );
    }

    [Fact]
    public void Modules_follow_their_dependencies_and_keep_supplied_order_otherwise()
    {
        IReadOnlyList<IModule> sorted = ModuleOrder.Sort([
            new TestModule("Billing", "users"),
            new TestModule("Reports"),
            new TestModule("Users"),
        ]);

        Assert.Equal(
            ["Users", "Billing", "Reports"],
            sorted.Select(x => x.Name)
        );
    }

    [Fact]
    public void Unknown_dependency_fails()
    {
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ModuleOrder.Sort([new TestModule("Billing", "Users")])
            );

        Assert.Contains(
            "unknown module 'Users'",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Cyclic_dependency_fails_with_the_path()
    {
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                ModuleOrder.Sort([
                    new TestModule("A", "B"),
                    new TestModule("B", "C"),
                    new TestModule("C", "A"),
                ])
            );

        Assert.Contains(
            "A -> B -> C -> A",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Self_dependency_and_duplicate_names_fail()
    {
        Assert.Throws<InvalidOperationException>(() =>
            ModuleOrder.Sort([new TestModule("A", "a")])
        );
        Assert.Throws<InvalidOperationException>(() =>
            ModuleOrder.Sort([new TestModule("A"), new TestModule("a")])
        );
    }

    [Fact]
    public void Invalid_module_set_registers_nothing()
    {
        ServiceCollection services = new();

        Assert.Throws<InvalidOperationException>(() =>
            services.AddModules(
                new ConfigurationBuilder().Build(),
                new TestModule("A"),
                new TestModule("B", "Missing")
            )
        );

        Assert.Empty(services);
    }

    [Fact]
    public void Later_calls_see_earlier_modules_and_reject_repeats()
    {
        ServiceCollection services = new();
        IConfiguration configuration = new ConfigurationBuilder().Build();
        TestModule users = new("Users");

        services.AddModules(configuration, users);
        services.AddModules(configuration, new TestModule("Billing", "Users"));

        Assert.Throws<InvalidOperationException>(() =>
            services.AddModules(configuration, users)
        );
        Assert.Equal(2, services.Count(x => x.ServiceType == typeof(IModule)));
    }

    [Fact]
    public async Task Modules_configure_and_map_in_dependency_order()
    {
        List<string> calls = [];
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddModules(
            builder.Configuration,
            new TestModule("Billing", calls, "Users"),
            new TestModule("Users", calls)
        );
        await using WebApplication app = builder.Build();
        app.MapModules();
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        Assert.Equal(
            [
                "configure:Users",
                "configure:Billing",
                "map:Users",
                "map:Billing",
            ],
            calls
        );
        Assert.Equal(
            ["Users", "Billing"],
            app.Services.GetServices<IModule>().Select(x => x.Name)
        );
        Assert.Equal(
            "Billing",
            await client.GetStringAsync(new Uri("/billing", UriKind.Relative))
        );
        HttpResponseMessage missing = await client.GetAsync(
            new Uri("/missing", UriKind.Relative)
        );
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
    }

    [Fact]
    public void Module_models_join_the_shared_model_in_order()
    {
        List<string> calls = [];
        DbContextOptions<SharedContext> options =
            new DbContextOptionsBuilder<SharedContext>()
                .UseInMemoryDatabase(Guid.NewGuid().ToString())
                .Options;
        using SharedContext context = new(
            options,
            [new NotesModel(calls), new TagsModel(calls)]
        );

        IModel model = context.Model;

        Assert.NotNull(model.FindEntityType(typeof(Note)));
        Assert.NotNull(model.FindEntityType(typeof(Tag)));
        Assert.Equal(["notes", "tags"], calls);
    }

    private sealed class TestModule(
        string name,
        List<string>? calls,
        params string[] dependencies
    ) : IModule
    {
        public string Name => name;

        public string Version => "1.0.0";

        public int DependencyReads { get; set; }

        public string[] Dependencies
        {
            get
            {
                DependencyReads++;
                return dependencies;
            }
        }

        public TestModule(string name, params string[] dependencies)
            : this(name, null, dependencies) { }

        public void ConfigureServices(
            IServiceCollection services,
            IConfiguration configuration
        ) => calls?.Add("configure:" + name);

        public void MapEndpoints(IEndpointRouteBuilder app)
        {
            calls?.Add("map:" + name);
            app.MapGet("/" + name, () => Results.Text(name));
        }
    }

    private sealed class SharedContext(
        DbContextOptions<SharedContext> options,
        IModuleModel[] modules
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.ApplyModuleModels(modules);
    }

    private sealed class NotesModel(List<string> calls) : IModuleModel
    {
        public void Configure(ModelBuilder modelBuilder)
        {
            calls.Add("notes");
            modelBuilder.Entity<Note>().HasKey(x => x.Id);
        }
    }

    private sealed class TagsModel(List<string> calls) : IModuleModel
    {
        public void Configure(ModelBuilder modelBuilder)
        {
            calls.Add("tags");
            modelBuilder.Entity<Tag>().HasKey(x => x.Id);
        }
    }

    private sealed class Note
    {
        public int Id { get; set; }
    }

    private sealed class Tag
    {
        public int Id { get; set; }
    }
}
