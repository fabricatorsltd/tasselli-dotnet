using System.Net;
using System.Net.Sockets;
using System.Text;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class ExternalHttpClientPolicyTests
{
    private const string Rejected = "External HTTP request rejected.";

    [Fact]
    public void InternalClientRefusesAnInvalidPolicy()
    {
        using var handler = new InspectHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))
        );

        Assert.Throws<ArgumentException>(() =>
            ExternalHttpClientFactory.Create(
                new ExternalHttpClientPolicy(),
                handler
            )
        );
    }

    [Fact]
    public void NetworkHandlerRefusesAnInvalidPolicy()
    {
        Assert.Throws<ArgumentException>(() =>
            ExternalHttpClientFactory.CreateNetworkHandler(
                new ExternalHttpClientPolicy()
            )
        );
    }

    [Fact]
    public async Task LoopbackListenerIsNeverContactedWithoutPrivateNetwork()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri($"https://127.0.0.1:{port}")],
            }
        );
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(5)
        );

        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(
                    new Uri($"https://127.0.0.1:{port}/keys"),
                    timeout.Token
                )
            );

        AssertRejected(error);
        Assert.False(listener.Pending());
    }

    [Fact]
    public async Task PrivateNetworkPolicyConnectsAndClosesTheSocketOnFailure()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri($"https://127.0.0.1:{port}")],
                AllowPrivateNetwork = true,
            }
        );
        using var deadline = new CancellationTokenSource(
            TimeSpan.FromSeconds(10)
        );
        Task<HttpResponseMessage> request = client.GetAsync(
            new Uri($"https://127.0.0.1:{port}/keys"),
            deadline.Token
        );

        using TcpClient accepted = await listener.AcceptTcpClientAsync(
            deadline.Token
        );
        NetworkStream stream = accepted.GetStream();
        await stream.WriteAsync(
            Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\n\r\n"),
            deadline.Token
        );
        await Assert.ThrowsAsync<HttpRequestException>(() => request);

        Assert.True(await ClosedByClientAsync(stream, deadline.Token));
    }

    [Fact]
    public async Task PrivateNetworkPolicyRejectsWhenNoAddressAccepts()
    {
        int port;
        using (var reserved = new TcpListener(IPAddress.Loopback, 0))
        {
            reserved.Start();
            port = ((IPEndPoint)reserved.LocalEndpoint).Port;
        }

        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri($"https://127.0.0.1:{port}")],
                AllowPrivateNetwork = true,
            }
        );

        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(new Uri($"https://127.0.0.1:{port}/keys"))
            );

        AssertRejected(error);
    }

    [Theory]
    [InlineData("172.31.255.255", false)]
    [InlineData("172.32.0.1", true)]
    [InlineData("100.127.255.255", false)]
    [InlineData("100.128.0.1", true)]
    [InlineData("1fff::1", false)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("3f00::1", true)]
    [InlineData("4000::1", false)]
    [InlineData("192.0.0.1", false)]
    [InlineData("192.0.1.1", true)]
    [InlineData("192.0.2.1", false)]
    [InlineData("192.0.3.1", true)]
    [InlineData("198.51.100.1", false)]
    [InlineData("198.51.101.1", true)]
    [InlineData("203.0.113.1", false)]
    [InlineData("203.0.114.1", true)]
    [InlineData("2001:db8::1", false)]
    [InlineData("2001:db9::1", true)]
    [InlineData("3fff:fff::1", false)]
    [InlineData("3fff:1000::1", true)]
    public void PrivateAndGlobalRangesEndAtTheirExactBounds(
        string address,
        bool expected
    ) =>
        Assert.Equal(
            expected,
            ExternalHttpClientFactory.IsPublicAddress(IPAddress.Parse(address))
        );

    [Theory]
    [InlineData("192.31.196.1")]
    [InlineData("192.52.193.1")]
    [InlineData("192.88.99.1")]
    [InlineData("192.175.48.1")]
    [InlineData("2001:2::1")]
    [InlineData("2001:20::1")]
    [InlineData("2001:1ff::1")]
    [InlineData("2620:4f:8000::1")]
    public void TheSharedRuleRefusesTheSpecialPurposeBlocksAddedToIt(
        string address
    ) =>
        Assert.False(
            ExternalHttpClientFactory.IsPublicAddress(IPAddress.Parse(address))
        );

    [Fact]
    public async Task ADnsFailureSurfacesAsTheResolverSocketException()
    {
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri("https://missing.invalid")],
            }
        );

        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(new Uri("https://missing.invalid/keys"))
            );

        Assert.IsType<SocketException>(error.InnerException);
    }

    [Fact]
    public void PolicyListsAndUrisAreBoundedInclusively()
    {
        var origin = new Uri("https://api.example.test");
        Uri[] origins =
        [
            .. Enumerable
                .Range(0, 33)
                .Select(i => new Uri("https://s" + i + ".example.test")),
        ];
        Uri[] endpoints =
        [
            .. Enumerable.Range(0, 65).Select(i => new Uri(origin, "e" + i)),
        ];
        var longest = new Uri(
            "https://api.example.test/" + new string('p', 2023)
        );
        using var handler = new InspectHandler(_ =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK))
        );
        HttpClient Create(ExternalHttpClientPolicy policy) =>
            ExternalHttpClientFactory.Create(policy, handler);

        Assert.Equal(2048, longest.OriginalString.Length);
        foreach (
            ExternalHttpClientPolicy accepted in new[]
            {
                new ExternalHttpClientPolicy
                {
                    AllowedOrigins = [.. origins[..32]],
                },
                new ExternalHttpClientPolicy
                {
                    AllowedOrigins = [origin],
                    PinnedEndpoints = [.. endpoints[..64]],
                },
                new ExternalHttpClientPolicy
                {
                    AllowedOrigins = [origin],
                    PinnedEndpoints = [longest],
                },
            }
        )
        {
            Create(accepted).Dispose();
        }
        foreach (
            ExternalHttpClientPolicy refused in new[]
            {
                new ExternalHttpClientPolicy { AllowedOrigins = [.. origins] },
                new ExternalHttpClientPolicy
                {
                    AllowedOrigins = [origin],
                    PinnedEndpoints = [.. endpoints],
                },
                new ExternalHttpClientPolicy
                {
                    AllowedOrigins = [origin],
                    PinnedEndpoints = [new Uri(longest.OriginalString + "p")],
                },
            }
        )
        {
            Assert.Equal(
                "Invalid external HTTP client policy.",
                Assert.Throws<ArgumentException>(() => Create(refused)).Message
            );
        }
    }

    [Fact]
    public async Task AnHttp2RequestIsSent()
    {
        int requests = 0;
        using var handler = new InspectHandler(_ =>
        {
            requests++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri("https://api.example.test")],
            },
            handler
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "https://api.example.test/self"
        )
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, requests);
    }

    [Theory]
    [InlineData(299, false)]
    [InlineData(300, true)]
    [InlineData(399, true)]
    [InlineData(400, false)]
    public async Task OnlyARedirectStatusIsRefused(int status, bool refused)
    {
        using var handler = new InspectHandler(_ =>
            Task.FromResult(new HttpResponseMessage((HttpStatusCode)status))
        );
        using HttpClient client = ExternalHttpClientFactory.Create(
            new ExternalHttpClientPolicy
            {
                AllowedOrigins = [new Uri("https://api.example.test")],
            },
            handler
        );
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "https://api.example.test/self"
        );

        if (refused)
        {
            Assert.Equal(
                Rejected,
                (
                    await Assert.ThrowsAsync<InvalidOperationException>(() =>
                        client.SendAsync(request)
                    )
                ).Message
            );
        }
        else
        {
            using HttpResponseMessage response = await client.SendAsync(
                request
            );
            Assert.Equal(status, (int)response.StatusCode);
        }
    }

    private static void AssertRejected(HttpRequestException error) =>
        Assert.True(
            error.InnerException
                is InvalidOperationException { Message: Rejected },
            error.InnerException?.ToString()
        );

    private static async Task<bool> ClosedByClientAsync(
        NetworkStream stream,
        CancellationToken cancellationToken
    )
    {
        byte[] buffer = new byte[4096];
        try
        {
            while (await stream.ReadAsync(buffer, cancellationToken) > 0) { }
        }
        catch (IOException) { }
        catch (SocketException) { }

        return true;
    }

    private sealed class InspectHandler(
        Func<HttpRequestMessage, Task<HttpResponseMessage>> send
    ) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        ) => send(request);
    }
}
