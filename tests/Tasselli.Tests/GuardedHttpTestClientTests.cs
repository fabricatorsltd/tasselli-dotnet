using System.Net;
using System.Security.Cryptography.X509Certificates;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The client products use in their tests: only the listed names and one loopback port, every rule still on.</summary>
public sealed class GuardedHttpTestClientTests
{
    private const string Host = "receiver.example.test";
    private const string PublicAddress = "93.184.216.34";

    [Theory]
    [InlineData(PublicAddress)]
    [InlineData("2606:2800:220:1::1")]
    public async Task A_listed_name_reaches_the_receiver_over_https(
        string address
    )
    {
        using var root = new TestAuthority();
        using X509Certificate2 certificate = root.Server(Host);
        using var server = new TlsServer(certificate);
        using HttpClient client = GuardedHttpTestClient.Create(
            Options(options => options.ExclusiveTrustedRoots = [root.Public]),
            server.Port,
            Names(address)
        );

        Assert.Equal(
            "ok",
            await client.GetStringAsync(new Uri("https://" + Host + "/"))
        );
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.1")]
    [InlineData(PublicAddress, "10.0.0.1")]
    public async Task The_address_rule_runs_on_the_given_addresses(
        params string[] addresses
    )
    {
        using GuardedHttpClientTests.LocalServer server = Server();
        using HttpClient client = GuardedHttpTestClient.Create(
            Options(),
            server.Port,
            Names(addresses)
        );

        await AssertRefusedAsync(
            client,
            "http://" + Host + "/",
            GuardedRefusal.NonPublicAddress
        );
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task The_denials_run_on_the_given_addresses()
    {
        using GuardedHttpClientTests.LocalServer server = Server();
        using HttpClient client = GuardedHttpTestClient.Create(
            Options(options =>
                options.DeniedNetworks = [
                    IPNetwork.Parse(PublicAddress + "/32"),
                ]
            ),
            server.Port,
            Names(PublicAddress)
        );

        await AssertRefusedAsync(
            client,
            "http://" + Host + "/",
            GuardedRefusal.NonPublicAddress
        );
        Assert.Equal(0, server.Connections);
    }

    [Theory]
    [InlineData("http://other.example.test/", GuardedRefusal.NoAddress)]
    [InlineData("http://" + PublicAddress + "/", GuardedRefusal.NoAddress)]
    [InlineData("http://127.0.0.1/", GuardedRefusal.Url)]
    [InlineData("http://localhost/", GuardedRefusal.Url)]
    public async Task Nothing_but_the_listed_names_is_reached(
        string target,
        GuardedRefusal reason
    )
    {
        using GuardedHttpClientTests.LocalServer server = Server();
        using HttpClient client = GuardedHttpTestClient.Create(
            Options(),
            server.Port,
            Names(PublicAddress)
        );

        await AssertRefusedAsync(client, target, reason);
        Assert.Equal(0, server.Connections);
    }

    [Fact]
    public async Task The_names_are_copied_and_match_in_any_case()
    {
        using GuardedHttpClientTests.LocalServer server = Server();
        IPAddress[] addresses = [IPAddress.Parse(PublicAddress)];
        var names = new Dictionary<string, IPAddress[]>
        {
            ["Receiver.Example.Test"] = addresses,
        };
        using HttpClient client = GuardedHttpTestClient.Create(
            Options(),
            server.Port,
            names
        );
        addresses[0] = IPAddress.Loopback;
        names.Clear();

        Assert.Equal(
            "ok",
            await client.GetStringAsync(new Uri("http://" + Host + "/"))
        );
    }

    [Theory]
    [InlineData(0)]
    [InlineData(65536)]
    public void A_port_out_of_range_is_refused(int port) =>
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            GuardedHttpTestClient.Create(Options(), port, Names(PublicAddress))
        );

    [Fact]
    public void The_options_are_checked_as_for_the_real_client() =>
        Assert.Throws<ArgumentException>(() =>
            GuardedHttpTestClient.Create(
                Options(options => options.MaximumCandidates = 0),
                443,
                Names(PublicAddress)
            )
        );

    private static GuardedHttpClientTests.LocalServer Server() =>
        new(_ =>
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        );

    private static Dictionary<string, IPAddress[]> Names(
        params string[] addresses
    ) => new() { [Host] = [.. addresses.Select(IPAddress.Parse)] };

    private static GuardedHttpOptions Options(
        Action<GuardedHttpOptions>? configure = null
    )
    {
        var options = new GuardedHttpOptions
        {
            RequireHttps = false,
            AllowedPorts = [80, 443],
            ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30),
            Timeout = TimeSpan.FromSeconds(120),
        };
        configure?.Invoke(options);
        return options;
    }

    private static async Task AssertRefusedAsync(
        HttpClient client,
        string target,
        GuardedRefusal reason
    )
    {
        GuardedDestinationException error =
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri(target))
            );
        Assert.Equal(reason, error.Reason);
    }
}
