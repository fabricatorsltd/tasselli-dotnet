using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Detection.AspNetCore.Drill;

namespace Tasselli.Integrations.Tests;

// The default drill loopback picks the address from the server's own bound
// addresses: plain http wins over https, other schemes are skipped, and a
// host with no usable address is refused.
public sealed class DrillLoopbackTests
{
    [Theory]
    [InlineData("http://127.0.0.1:5000", "http://127.0.0.1:5000/")]
    [InlineData("https://127.0.0.1:5001", "https://127.0.0.1:5001/")]
    [InlineData("http://*:5000", "http://localhost:5000/")]
    public void TheOnlyBoundAddressIsTheTarget(string bound, string expected)
    {
        using HttpClient client = new DrillLoopback().Create(Context(bound));

        Assert.Equal(new Uri(expected), client.BaseAddress);
        Assert.Equal(TimeSpan.FromMinutes(5), client.Timeout);
    }

    [Theory]
    [InlineData("http://127.0.0.1:5000", "https://127.0.0.1:5001")]
    [InlineData("https://127.0.0.1:5001", "http://127.0.0.1:5000")]
    public void PlainHttpWinsOverHttps(string first, string second)
    {
        using HttpClient client = new DrillLoopback().Create(
            Context(first, second)
        );

        Assert.Equal(new Uri("http://127.0.0.1:5000/"), client.BaseAddress);
    }

    [Fact]
    public void OtherSchemesAreSkipped()
    {
        using HttpClient client = new DrillLoopback().Create(
            Context("ftp://127.0.0.1:21", "https://127.0.0.1:5001", "unix:x")
        );

        Assert.Equal(new Uri("https://127.0.0.1:5001/"), client.BaseAddress);
    }

    [Theory]
    [InlineData]
    [InlineData("ftp://127.0.0.1:21")]
    [InlineData("not an address")]
    public void NoUsableAddressIsRefused(params string[] bound)
    {
        Assert.Throws<InvalidOperationException>(() =>
            new DrillLoopback().Create(Context(bound))
        );
    }

    [Fact]
    public void AHostWithoutAServerIsRefused()
    {
        DefaultHttpContext context = new()
        {
            RequestServices = new ServiceCollection().BuildServiceProvider(),
        };

        Assert.Throws<InvalidOperationException>(() =>
            new DrillLoopback().Create(context)
        );
    }

    private static DefaultHttpContext Context(params string[] bound)
    {
        ServerAddressesFeature addresses = new();
        foreach (string address in bound)
        {
            addresses.Addresses.Add(address);
        }
        FeatureCollection features = new();
        features.Set<IServerAddressesFeature>(addresses);
        return new DefaultHttpContext
        {
            RequestServices = new ServiceCollection()
                .AddSingleton<IServer>(_ => new BoundServer(features))
                .BuildServiceProvider(),
        };
    }

    private sealed class BoundServer(IFeatureCollection features) : IServer
    {
        public IFeatureCollection Features => features;

        public Task StartAsync<TContext>(
            IHttpApplication<TContext> application,
            CancellationToken cancellationToken
        )
            where TContext : notnull => Task.CompletedTask;

        public Task StopAsync(CancellationToken cancellationToken) =>
            Task.CompletedTask;

        public void Dispose() { }
    }
}
