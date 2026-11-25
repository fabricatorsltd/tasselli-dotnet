using System.Net;
using System.Reflection;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Fabricators.Foundation.Tests;

public sealed class EndpointRegistrationTests
{
    [Fact]
    public void Discovery_metadata_is_reused_between_host_compositions()
    {
        var assembly = new CountingAssembly();
        var first = new ServiceCollection();
        var second = new ServiceCollection();
        first.AddEndpoints(assembly);
        second.AddEndpoints(assembly);
        Assert.Equal(1, assembly.Reads);
        Assert.Single(first);
        Assert.Single(second);
    }

    [Fact]
    public void Registration_requires_approved_assemblies()
    {
        ServiceCollection services = new();

        Assert.Throws<ArgumentException>(() => services.AddEndpoints());
        Assert.Throws<ArgumentException>(() =>
            services.AddEndpoints(typeof(PingEndpoint).Assembly, null!)
        );
    }

    [Fact]
    public void Repeated_registration_keeps_one_descriptor_per_endpoint()
    {
        ServiceCollection services = new();

        services.AddEndpoints(typeof(PingEndpoint).Assembly);
        services.AddEndpoints(
            typeof(PingEndpoint).Assembly,
            typeof(IEndpoint).Assembly
        );

        Assert.Single(services, x =>
            x.ImplementationType == typeof(PingEndpoint)
        );
        Assert.Single(services, x =>
            x.ImplementationType == typeof(InternalEndpoint)
        );
        Assert.DoesNotContain(services, x =>
            x.ImplementationType == typeof(AbstractEndpoint)
        );
    }

    [Fact]
    public async Task Endpoints_map_onto_a_route_group()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddEndpoints(typeof(PingEndpoint).Assembly);
        await using WebApplication app = builder.Build();
        RouteGroupBuilder api = app.MapGroup("/api").MapEndpoints();
        Assert.NotNull(api);
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();

        Assert.Equal(
            "pong",
            await client.GetStringAsync(new Uri("/api/ping", UriKind.Relative))
        );
        Assert.Equal(
            "internal",
            await client.GetStringAsync(
                new Uri("/api/internal", UriKind.Relative)
            )
        );
        HttpResponseMessage outside = await client.GetAsync(
            new Uri("/ping", UriKind.Relative)
        );
        Assert.Equal(HttpStatusCode.NotFound, outside.StatusCode);
    }

    public sealed class PingEndpoint : IEndpoint
    {
        public void MapEndpoint(IEndpointRouteBuilder app) =>
            app.MapGet("/ping", () => Results.Text("pong"));
    }

    internal sealed class InternalEndpoint : IEndpoint
    {
        public void MapEndpoint(IEndpointRouteBuilder app) =>
            app.MapGet("/internal", () => Results.Text("internal"));
    }

    public abstract class AbstractEndpoint : IEndpoint
    {
        public abstract void MapEndpoint(IEndpointRouteBuilder app);
    }

    private sealed class CountingAssembly : Assembly
    {
        public int Reads { get; private set; }

        public override Type[] GetTypes()
        {
            Reads++;
            return [typeof(PingEndpoint)];
        }
    }
}
