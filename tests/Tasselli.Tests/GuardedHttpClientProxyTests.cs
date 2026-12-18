using System.Net;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>
/// The guarded client never uses a proxy. HttpClient.DefaultProxy is read from HTTPS_PROXY once per process,
/// so the test sets it directly, alone in its collection.
/// </summary>
[Collection(GuardedProxyCollection.Name)]
public sealed class GuardedHttpClientProxyTests
{
    [Fact]
    public async Task The_default_proxy_is_never_used()
    {
        using var service = new GuardedHttpClientTests.LocalServer(_ =>
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect"
        );
        using var proxy = new GuardedHttpClientTests.LocalServer(_ =>
            "HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nproxied"
        );
        IWebProxy previous = HttpClient.DefaultProxy;
        HttpClient.DefaultProxy = new FixedProxy(
            new Uri("http://proxy.example.test:" + proxy.Port)
        );
        try
        {
            var network = new GuardedHttpClientTests.Network(IPAddress.Loopback)
            {
                Admit = _ => true,
            };
            using HttpClient client = network.Create(
                new GuardedHttpOptions
                {
                    RequireHttps = false,
                    AllowedPorts = [],
                    ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30),
                    Timeout = TimeSpan.FromSeconds(120),
                }
            );

            using HttpResponseMessage response = await client.GetAsync(
                service.Uri("/")
            );

            Assert.Equal("direct", await response.Content.ReadAsStringAsync());
            Assert.Equal(1, service.Connections);
            Assert.Equal(0, proxy.Connections);
        }
        finally
        {
            HttpClient.DefaultProxy = previous;
        }
    }

    private sealed class FixedProxy(Uri address) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }

        public Uri GetProxy(Uri destination) => address;

        public bool IsBypassed(Uri host) => false;
    }
}

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class GuardedProxyCollection
{
    public const string Name = "Guarded proxy";
}
