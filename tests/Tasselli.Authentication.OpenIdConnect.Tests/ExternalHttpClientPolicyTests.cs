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
