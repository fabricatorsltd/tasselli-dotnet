using System.Collections.Immutable;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The guarded client with its own trusted roots: real TLS on loopback, with the address rule in place.</summary>
public sealed class GuardedHttpClientTrustTests
{
    private const string Host = "receiver.example.test";

    private static readonly IPAddress PublicAddress = IPAddress.Parse(
        "93.184.216.34"
    );

    [Fact]
    public async Task A_private_ca_is_accepted_only_with_its_root()
    {
        using var root = new TestAuthority();
        using X509Certificate2 certificate = root.Server(Host);
        using var server = new TlsServer(certificate);

        using HttpClient trusting = Client(server, [root.Public]);
        Assert.Equal("ok", await trusting.GetStringAsync(Url()));

        using HttpClient byDefault = Client(server, []);
        await AssertUntrustedAsync(byDefault);
        Assert.Equal(1, server.Requests);
    }

    [Fact]
    public async Task Every_configured_root_is_trusted()
    {
        using var first = new TestAuthority();
        using var second = new TestAuthority();
        using X509Certificate2 certificate = second.Server(Host);
        using var server = new TlsServer(certificate);
        using HttpClient client = Client(server, [first.Public, second.Public]);

        Assert.Equal("ok", await client.GetStringAsync(Url()));
    }

    [Fact]
    public async Task Another_ca_is_refused_even_when_the_server_sends_its_root()
    {
        using var root = new TestAuthority();
        using var other = new TestAuthority();
        using X509Certificate2 certificate = other.Server(Host);
        using var server = new TlsServer(certificate, [other.Public]);
        using HttpClient client = Client(server, [root.Public]);

        await AssertUntrustedAsync(client);
        Assert.Equal(0, server.Requests);
    }

    [Theory]
    [InlineData("other.example.test", -10, 10, TestAuthority.ServerUsage)]
    [InlineData(Host, -10, -1, TestAuthority.ServerUsage)]
    [InlineData(Host, 1, 10, TestAuthority.ServerUsage)]
    [InlineData(Host, -10, 10, TestAuthority.ClientUsage)]
    public async Task A_wrong_host_date_or_usage_is_refused_with_the_root(
        string host,
        int notBefore,
        int notAfter,
        string usage
    )
    {
        using var root = new TestAuthority();
        using X509Certificate2 certificate = root.Server(
            host,
            notBefore,
            notAfter,
            usage
        );
        using var server = new TlsServer(certificate);
        using HttpClient client = Client(server, [root.Public]);

        await AssertUntrustedAsync(client);
        Assert.Equal(0, server.Requests);
    }

    [Fact]
    public async Task An_intermediate_must_come_from_the_server()
    {
        using var root = new TestAuthority();
        using var intermediate = new TestAuthority(
            root,
            notBefore: -50,
            notAfter: 50
        );
        using X509Certificate2 certificate = intermediate.Server(Host);

        using (var incomplete = new TlsServer(certificate))
        {
            using HttpClient client = Client(incomplete, [root.Public]);
            await AssertUntrustedAsync(client);
        }
        using (var complete = new TlsServer(certificate, [intermediate.Public]))
        {
            using HttpClient client = Client(complete, [root.Public]);
            Assert.Equal("ok", await client.GetStringAsync(Url()));
        }
    }

    // Linux and Windows fetch a missing issuer from the URL in the server's
    // certificate unless the chain policy says no.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_issuer_url_of_the_server_is_never_fetched(bool roots)
    {
        using var issuer = new TcpListener(IPAddress.Loopback, 0);
        issuer.Start();
        using var root = new TestAuthority();
        using var intermediate = new TestAuthority(
            root,
            notBefore: -50,
            notAfter: 50
        );
        using X509Certificate2 certificate = intermediate.Server(
            Host,
            issuerUrl: $"http://{issuer.LocalEndpoint}/issuer.cer"
        );
        using var server = new TlsServer(certificate);
        using HttpClient client = Client(server, roots ? [root.Public] : []);

        await AssertUntrustedAsync(client);
        Assert.Equal(1, server.Connections);
        Assert.False(issuer.Pending());
    }

    [Fact]
    public async Task A_root_disposed_after_create_still_serves_new_connections()
    {
        using var root = new TestAuthority();
        using X509Certificate2 certificate = root.Server(Host);
        using var server = new TlsServer(certificate);
        X509Certificate2 configured = root.Public;
        using HttpClient client = Client(server, [configured]);
        configured.Dispose();

        Assert.Equal("ok", await client.GetStringAsync(Url()));
        Assert.Equal("ok", await client.GetStringAsync(Url()));
        Assert.Equal(2, server.Connections);
    }

    [Fact]
    public async Task The_address_rule_still_applies_with_roots()
    {
        using var root = new TestAuthority();
        using X509Certificate2 certificate = root.Server(Host);
        using var server = new TlsServer(certificate);

        using HttpClient client = Client(
            server,
            [root.Public],
            IPAddress.Loopback
        );
        GuardedDestinationException name =
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(Url())
            );
        Assert.Equal(GuardedRefusal.NonPublicAddress, name.Reason);

        GuardedDestinationException literal =
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://127.0.0.1/"))
            );
        Assert.Equal(GuardedRefusal.Url, literal.Reason);
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public void Certificates_that_are_not_roots_are_refused_at_create()
    {
        using var root = new TestAuthority();
        using var intermediate = new TestAuthority(
            root,
            notBefore: -50,
            notAfter: 50
        );
        using var leaf = new TestAuthority(authority: false);
        using var signer = new TestAuthority(
            usage: X509KeyUsageFlags.DigitalSignature
        );
        ImmutableArray<X509Certificate2>[] refused =
        [
            default,
            [null!],
            [root.Certificate],
            [intermediate.Public],
            [leaf.Public],
            [signer.Public],
            [root.Public, leaf.Public],
        ];
        foreach (ImmutableArray<X509Certificate2> roots in refused)
        {
            ArgumentException error = Assert.Throws<ArgumentException>(() =>
                Create(roots)
            );
            Assert.Equal(
                "ExclusiveTrustedRoots holds self-issued CA certificates without a private key.",
                error.Message
            );
        }

        using var plain = new TestAuthority(usage: null);
        Create([plain.Public]);
    }

    [Fact]
    public void One_root_must_be_valid_now()
    {
        using var current = new TestAuthority();
        using var expired = new TestAuthority(notAfter: -1);
        using var future = new TestAuthority(notBefore: 1);

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            Create([expired.Public, future.Public])
        );
        Assert.Equal(
            "ExclusiveTrustedRoots needs a certificate that is valid now.",
            error.Message
        );
        Create([expired.Public, current.Public, future.Public]);
    }

    [Fact]
    public async Task An_expired_root_is_not_trusted_next_to_a_valid_one()
    {
        using var current = new TestAuthority();
        using var expired = new TestAuthority(notAfter: -1);
        using X509Certificate2 certificate = expired.Server(Host);
        using var server = new TlsServer(certificate);
        using HttpClient client = Client(
            server,
            [current.Public, expired.Public]
        );

        await AssertUntrustedAsync(client);
        Assert.Equal(0, server.Requests);
    }

    private static void Create(ImmutableArray<X509Certificate2> roots) =>
        GuardedHttpClientFactory
            .Create(new GuardedHttpOptions { ExclusiveTrustedRoots = roots })
            .Dispose();

    private static Uri Url() => new("https://" + Host + "/");

    // The name resolves to a public address, so the real address rule runs;
    // only the socket goes to the server instead.
    private static HttpClient Client(
        TlsServer server,
        ImmutableArray<X509Certificate2> roots,
        IPAddress? answer = null
    ) =>
        GuardedHttpClientFactory.Create(
            new GuardedHttpOptions
            {
                ExclusiveTrustedRoots = roots,
                ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30),
                Timeout = TimeSpan.FromSeconds(120),
            },
            settings =>
                settings with
                {
                    Resolve = (_, _) =>
                        Task.FromResult<IPAddress[]>([answer ?? PublicAddress]),
                    Connect = (socket, _, cancellationToken) =>
                        socket.ConnectAsync(
                            new IPEndPoint(IPAddress.Loopback, server.Port),
                            cancellationToken
                        ),
                }
        );

    // A TLS failure, not a refusal of the address rule.
    private static async Task AssertUntrustedAsync(HttpClient client)
    {
        HttpRequestException error =
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.GetAsync(Url())
            );
        Assert.IsType<AuthenticationException>(error.InnerException);
    }
}
