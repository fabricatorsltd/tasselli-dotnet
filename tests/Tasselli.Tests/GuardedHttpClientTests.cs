using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Tasselli.Kernel.Net;
using Xunit;

namespace Tasselli.Tests;

/// <summary>The guarded outbound HTTP client: the address rule, the checks before the network, the connect rules and the response limits.</summary>
public sealed class GuardedHttpClientTests
{
    private const string Message = "The outbound request was refused.";

    // The first and last address of every block of the address table and the
    // addresses just outside it.
    [Theory]
    [InlineData("0.0.0.0", false)]
    [InlineData("0.255.255.255", false)]
    [InlineData("1.0.0.0", true)]
    [InlineData("10.0.0.0", false)]
    [InlineData("10.255.255.255", false)]
    [InlineData("9.255.255.255", true)]
    [InlineData("11.0.0.0", true)]
    [InlineData("100.64.0.0", false)]
    [InlineData("100.127.255.255", false)]
    [InlineData("100.63.255.255", true)]
    [InlineData("100.128.0.0", true)]
    [InlineData("127.0.0.0", false)]
    [InlineData("127.255.255.255", false)]
    [InlineData("126.255.255.255", true)]
    [InlineData("128.0.0.0", true)]
    [InlineData("169.254.0.0", false)]
    [InlineData("169.254.255.255", false)]
    [InlineData("169.253.255.255", true)]
    [InlineData("169.255.0.0", true)]
    [InlineData("172.16.0.0", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("172.15.255.255", true)]
    [InlineData("172.32.0.0", true)]
    [InlineData("192.0.0.0", false)]
    [InlineData("192.0.0.255", false)]
    [InlineData("191.255.255.255", true)]
    [InlineData("192.0.1.0", true)]
    [InlineData("192.0.2.0", false)]
    [InlineData("192.0.2.255", false)]
    [InlineData("192.0.1.255", true)]
    [InlineData("192.0.3.0", true)]
    [InlineData("192.31.196.0", false)]
    [InlineData("192.31.196.255", false)]
    [InlineData("192.31.195.255", true)]
    [InlineData("192.31.197.0", true)]
    [InlineData("192.52.193.0", false)]
    [InlineData("192.52.193.255", false)]
    [InlineData("192.52.192.255", true)]
    [InlineData("192.52.194.0", true)]
    [InlineData("192.88.99.0", false)]
    [InlineData("192.88.99.255", false)]
    [InlineData("192.88.98.255", true)]
    [InlineData("192.88.100.0", true)]
    [InlineData("192.168.0.0", false)]
    [InlineData("192.168.255.255", false)]
    [InlineData("192.167.255.255", true)]
    [InlineData("192.169.0.0", true)]
    [InlineData("192.175.48.0", false)]
    [InlineData("192.175.48.255", false)]
    [InlineData("192.175.47.255", true)]
    [InlineData("192.175.49.0", true)]
    [InlineData("198.18.0.0", false)]
    [InlineData("198.19.255.255", false)]
    [InlineData("198.17.255.255", true)]
    [InlineData("198.20.0.0", true)]
    [InlineData("198.51.100.0", false)]
    [InlineData("198.51.100.255", false)]
    [InlineData("198.51.99.255", true)]
    [InlineData("198.51.101.0", true)]
    [InlineData("203.0.113.0", false)]
    [InlineData("203.0.113.255", false)]
    [InlineData("203.0.112.255", true)]
    [InlineData("203.0.114.0", true)]
    [InlineData("224.0.0.0", false)]
    [InlineData("239.255.255.255", false)]
    [InlineData("223.255.255.255", true)]
    [InlineData("240.0.0.0", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("255.255.255.254", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("::2", false)]
    [InlineData("64:ff9b::", false)]
    [InlineData("64:ff9b::ffff:ffff", false)]
    [InlineData("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("64:ff9b::1:0:0", false)]
    [InlineData("64:ff9b:1::", false)]
    [InlineData("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("64:ff9b:0:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("64:ff9b:2::", false)]
    [InlineData("100::", false)]
    [InlineData("100::ffff:ffff:ffff:ffff", false)]
    [InlineData("ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("100:0:0:1::", false)]
    [InlineData("100::1:ffff:ffff:ffff:ffff", false)]
    [InlineData("100:0:0:2::", false)]
    [InlineData("5f00::", false)]
    [InlineData("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("5f01::", false)]
    [InlineData("fc00::", false)]
    [InlineData("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("fe00::", false)]
    [InlineData("fe80::", false)]
    [InlineData("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("fec0::", false)]
    [InlineData("ff00::", false)]
    [InlineData("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("2001::", false)]
    [InlineData("2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2001:200::", true)]
    [InlineData("2001:db8::", false)]
    [InlineData("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2001:db9::", true)]
    [InlineData("2002::", false)]
    [InlineData("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2003::", true)]
    [InlineData("2620:4f:8000::", false)]
    [InlineData("2620:4f:8000:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("2620:4f:7fff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("2620:4f:8001::", true)]
    [InlineData("3fff::", false)]
    [InlineData("3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("3fff:1000::", true)]
    [InlineData("2000::", true)]
    [InlineData("3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true)]
    [InlineData("1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false)]
    [InlineData("4000::", false)]
    public void Every_block_ends_at_its_exact_bounds(
        string address,
        bool expected
    ) =>
        Assert.Equal(
            expected,
            GuardedHttpClientFactory.IsPublicAddress(IPAddress.Parse(address))
        );

    [Theory]
    [InlineData("::ffff:8.8.8.8", true)]
    [InlineData("::ffff:10.0.0.1", false)]
    [InlineData("::ffff:127.0.0.1", false)]
    [InlineData("::ffff:169.254.169.254", false)]
    [InlineData("::ffff:192.88.99.1", false)]
    [InlineData("::8.8.8.8", false)]
    [InlineData("2002:0808:0808::1", false)]
    [InlineData("2002:a9fe:a9fe::1", false)]
    [InlineData("2001:0:4136:e378:8000:63bf:3fff:fdd2", false)]
    [InlineData("64:ff9b::808:808", false)]
    [InlineData("1.1.1.1", true)]
    [InlineData("2606:4700:4700::1111", true)]
    public void Mapped_forms_are_read_as_ipv4_and_transition_forms_are_refused(
        string address,
        bool expected
    ) =>
        Assert.Equal(
            expected,
            GuardedHttpClientFactory.IsPublicAddress(IPAddress.Parse(address))
        );

    [Theory]
    [InlineData("10.0.0.1", true)]
    [InlineData("100.64.0.1", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("192.168.1.1", true)]
    [InlineData("fd00::1", true)]
    [InlineData("::ffff:10.0.0.1", true)]
    [InlineData("127.0.0.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("::1", false)]
    [InlineData("::", false)]
    [InlineData("fe80::1", false)]
    [InlineData("192.0.2.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("168.63.129.16", false)]
    [InlineData("::ffff:168.63.129.16", false)]
    [InlineData("fd00:c1::a9fe:a9fe", false)]
    [InlineData("fd00:ec2::23", false)]
    [InlineData("fd00:ec2::254", false)]
    [InlineData("fd20:ce::254", false)]
    [InlineData("fd20:ce::253", true)]
    [InlineData("fd00:ec3::1", true)]
    public void AllowPrivate_opens_only_the_private_blocks(
        string address,
        bool expected
    )
    {
        Assert.Equal(
            expected,
            GuardedHttpClientFactory.IsAllowed(
                IPAddress.Parse(address),
                GuardedPrivateNetwork.AllowPrivate
            )
        );
        Assert.False(
            GuardedHttpClientFactory.IsAllowed(
                IPAddress.Parse(address),
                GuardedPrivateNetwork.Refuse
            )
        );
    }

    [Fact]
    public void Options_out_of_range_are_refused_at_create()
    {
        Action<GuardedHttpOptions>[] refused =
        [
            options => options.Destinations = (GuardedDestinations)2,
            options => options.Destinations = GuardedDestinations.AllowList,
            options => options.AllowAsync = Allow(true),
            options => options.AllowedPorts = default,
            options => options.AllowedPorts = [0],
            options => options.AllowedPorts = [65536],
            options => options.AddressFamilies = (GuardedAddressFamilies)3,
            options => options.PrivateNetwork = (GuardedPrivateNetwork)2,
            options => options.ResponseOverflow = (GuardedOverflow)2,
            options => options.MaximumCandidates = 0,
            options => options.MaximumCandidates = 17,
            options =>
                options.ConnectTimeoutPerCandidate = TimeSpan.FromMilliseconds(
                    99
                ),
            options =>
                options.ConnectTimeoutPerCandidate = TimeSpan.FromMilliseconds(
                    30_001
                ),
            options => options.Timeout = TimeSpan.FromMilliseconds(999),
            options => options.Timeout = TimeSpan.FromMilliseconds(120_001),
            options => options.MaximumResponseBytes = -1,
            options => options.MaximumResponseBytes = 16 * 1024 * 1024 + 1,
            options => options.MaximumResponseHeadersKilobytes = 0,
            options => options.MaximumResponseHeadersKilobytes = 257,
            options =>
                options.PooledConnectionLifetime = TimeSpan.FromTicks(-1),
            options =>
                options.PooledConnectionLifetime = TimeSpan
                    .FromHours(1)
                    .Add(TimeSpan.FromTicks(1)),
            options =>
                options.PooledConnectionIdleTimeout = TimeSpan.FromTicks(-1),
            options => options.MaxConnectionsPerServer = 0,
            options => options.MaxConnectionsPerServer = 257,
            options => options.DeniedNetworks = default,
            options => options.DeniedNetworks = [default],
            options => options.DeniedNetworks = [IPNetwork.Parse("0.0.0.0/0")],
            options =>
                options.DeniedNetworks = [
                    IPNetwork.Parse("::ffff:203.0.112.0/120"),
                ],
            options => options.AllowSingleLabelNames = true,
        ];
        foreach (Action<GuardedHttpOptions> configure in refused)
        {
            var options = new GuardedHttpOptions();
            configure(options);
            Assert.ThrowsAny<ArgumentException>(() =>
                GuardedHttpClientFactory.Create(options)
            );
        }

        Action<GuardedHttpOptions>[] accepted =
        [
            options => { },
            options =>
            {
                options.Destinations = GuardedDestinations.AllowList;
                options.AllowAsync = Allow(true);
            },
            options => options.AllowedPorts = [],
            options => options.AllowedPorts = [1, 65535],
            options => options.MaximumCandidates = 16,
            options =>
                options.ConnectTimeoutPerCandidate = TimeSpan.FromMilliseconds(
                    100
                ),
            options =>
                options.ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30),
            options => options.Timeout = TimeSpan.FromSeconds(1),
            options => options.Timeout = TimeSpan.FromSeconds(120),
            options => options.MaximumResponseBytes = 0,
            options => options.MaximumResponseBytes = 16 * 1024 * 1024,
            options => options.MaximumResponseHeadersKilobytes = 256,
            options => options.PooledConnectionLifetime = TimeSpan.Zero,
            options =>
                options.PooledConnectionIdleTimeout = TimeSpan.FromHours(1),
            options => options.MaxConnectionsPerServer = 256,
            options =>
                options.DeniedNetworks = [
                    IPNetwork.Parse("93.184.216.34/32"),
                    IPNetwork.Parse("2606:2800::/32"),
                ],
            options => options.DenyAddress = _ => false,
            options =>
            {
                options.PrivateNetwork = GuardedPrivateNetwork.AllowPrivate;
                options.AllowSingleLabelNames = true;
            },
        ];
        foreach (Action<GuardedHttpOptions> configure in accepted)
        {
            var options = new GuardedHttpOptions();
            configure(options);
            GuardedHttpClientFactory.Create(options).Dispose();
        }
    }

    [Fact]
    public async Task Options_changed_after_create_do_not_change_the_client()
    {
        var network = new Network();
        var options = new GuardedHttpOptions();
        using HttpClient client = network.Create(options);
        options.RequireHttps = false;
        options.AllowedPorts = [];

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("http://service.example.test:8080/"))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Theory]
    [InlineData("http://service.example.test/")]
    [InlineData("ftp://service.example.test/")]
    [InlineData("https://service.example.test:444/")]
    [InlineData("https://user:secret@service.example.test/")]
    [InlineData("https://service.example.test/#fragment")]
    [InlineData("https://intranet/")]
    [InlineData("https://intranet./")]
    [InlineData("https://localhost/")]
    [InlineData("https://api.localhost/")]
    [InlineData("https://printer.local/")]
    [InlineData("https://db.internal/")]
    [InlineData("https://db.internal./")]
    [InlineData("https://DB.INTERNAL/")]
    [InlineData("https://nas.home.arpa/")]
    [InlineData("https://home.arpa/")]
    [InlineData("https://10.0.0.1/")]
    [InlineData("https://127.0.0.1/")]
    [InlineData("https://0x7f000001/")]
    [InlineData("https://169.254.169.254/")]
    [InlineData("https://[::1]/")]
    [InlineData("https://[::ffff:127.0.0.1]/")]
    [InlineData("https://[fe80::1]/")]
    public async Task Urls_are_refused_before_the_network(string target)
    {
        var network = new Network();
        using HttpClient client = network.Create(new GuardedHttpOptions());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri(target))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Theory]
    [InlineData("https://intranet/")]
    [InlineData("https://intranet./")]
    [InlineData("https://receiver:8443/hooks")]
    public async Task A_single_label_name_reaches_the_resolver_when_allowed(
        string target
    )
    {
        var network = new Network(IPAddress.Parse("10.1.2.3"));
        using HttpClient client = network.Create(SingleLabel());

        // The stub connector refuses every connect, so an admitted address
        // ends as Unreachable after it was tried.
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri(target))
            ),
            GuardedRefusal.Unreachable
        );
        Assert.Equal(1, network.Resolutions);
        Assert.Equal(new[] { IPAddress.Parse("10.1.2.3") }, network.Connects);
    }

    [Fact]
    public async Task A_trailing_dot_reaches_the_resolver()
    {
        var network = new Network(IPAddress.Parse("10.1.2.3"));
        using HttpClient client = network.Create(SingleLabel());

        await Assert.ThrowsAsync<GuardedDestinationException>(() =>
            client.GetAsync(new Uri("https://intranet./"))
        );
        Assert.Equal("intranet.", Assert.Single(network.Hosts));
    }

    [Theory]
    [InlineData("https://localhost/")]
    [InlineData("https://LOCALHOST./")]
    [InlineData("https://local/")]
    [InlineData("https://internal/")]
    [InlineData("https://api.localhost/")]
    [InlineData("https://printer.local/")]
    public async Task Local_names_stay_refused_with_single_label_names(
        string target
    )
    {
        var network = new Network(IPAddress.Parse("10.1.2.3"));
        using HttpClient client = network.Create(SingleLabel());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri(target))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("93.184.216.34")]
    public async Task A_single_label_name_still_passes_the_address_rule_and_denials(
        string address
    )
    {
        var network = new Network(
            IPAddress.Parse("10.1.2.3"),
            IPAddress.Parse(address)
        );
        using HttpClient client = network.Create(
            SingleLabel(options =>
                options.DeniedNetworks = [IPNetwork.Parse("93.184.216.0/24")]
            )
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://intranet/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task AllowPrivate_alone_still_refuses_a_single_label_name()
    {
        var network = new Network(IPAddress.Parse("10.1.2.3"));
        using HttpClient client = network.Create(
            new GuardedHttpOptions
            {
                PrivateNetwork = GuardedPrivateNetwork.AllowPrivate,
            }
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://intranet/"))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Fact]
    public async Task Long_uris_host_overrides_and_newer_versions_are_refused()
    {
        var network = new Network();
        using HttpClient client = network.Create(new GuardedHttpOptions());
        string longest =
            "https://service.example.test/" + new string('p', 2019);
        Assert.Equal(2048, longest.Length);

        Func<HttpRequestMessage>[] requests =
        [
            () => new(HttpMethod.Get, longest + "p"),
            () =>
                new(HttpMethod.Get, "https://service.example.test/")
                {
                    Headers = { Host = "metadata.internal" },
                },
            () =>
                new(HttpMethod.Get, "https://service.example.test/")
                {
                    Version = new Version(3, 0),
                    VersionPolicy = HttpVersionPolicy.RequestVersionExact,
                },
            () =>
                new(HttpMethod.Get, "https://service.example.test/")
                {
                    VersionPolicy = HttpVersionPolicy.RequestVersionOrHigher,
                },
        ];
        foreach (Func<HttpRequestMessage> create in requests)
        {
            using HttpRequestMessage request = create();
            AssertRefused(
                await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                    client.SendAsync(request)
                ),
                GuardedRefusal.Url
            );
        }
        Assert.Equal(0, network.Resolutions);

        // The longest URI passes the checks and reaches the resolver.
        await Assert.ThrowsAsync<GuardedDestinationException>(() =>
            client.GetAsync(new Uri(longest))
        );
        Assert.Equal(1, network.Resolutions);
    }

    [Fact]
    public void A_synchronous_send_is_refused()
    {
        var network = new Network();
        using HttpClient client = network.Create(new GuardedHttpOptions());
        using var request = new HttpRequestMessage(
            HttpMethod.Get,
            "https://service.example.test/"
        );

        Assert.Throws<NotSupportedException>(() => client.Send(request));
        Assert.Equal(0, network.Resolutions);
    }

    [Fact]
    public async Task A_name_with_any_non_public_answer_is_refused_before_connect()
    {
        var network = new Network(
            IPAddress.Parse("93.184.216.34"),
            IPAddress.Parse("10.0.0.1")
        );
        using HttpClient client = network.Create(new GuardedHttpOptions());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Empty(network.Connects);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("169.254.169.254")]
    [InlineData("::ffff:10.1.2.3")]
    [InlineData("fd00::1")]
    [InlineData("192.88.99.1")]
    public async Task A_name_resolving_to_a_refused_block_is_refused(
        string address
    )
    {
        var network = new Network(IPAddress.Parse(address));
        using HttpClient client = network.Create(new GuardedHttpOptions());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task A_name_that_does_not_resolve_has_no_address()
    {
        var failing = new Network { Failure = new SocketException(11001) };
        using HttpClient first = failing.Create(new GuardedHttpOptions());
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                first.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NoAddress
        );

        var empty = new Network();
        using HttpClient second = empty.Create(new GuardedHttpOptions());
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                second.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NoAddress
        );
    }

    [Fact]
    public async Task The_socket_connects_to_the_address_that_was_checked()
    {
        using var server = new LocalServer(_ => Ok("checked"));
        // Loopback stands in for a public address here; the second answer
        // is what a rebinding resolver would give after the check.
        var network = new Network(IPAddress.Loopback)
        {
            Admit = IPAddress.IsLoopback,
            Later = [IPAddress.Parse("10.0.0.1")],
        };
        using (HttpClient client = network.Create(Local()))
        {
            using HttpResponseMessage response = await client.GetAsync(
                server.Uri("/")
            );
            Assert.Equal("checked", await response.Content.ReadAsStringAsync());
        }
        Assert.Equal(1, network.Resolutions);
        Assert.Equal(new[] { IPAddress.Loopback }, network.Connects);

        // A later connection resolves again and the private answer is refused.
        using (HttpClient client = network.Create(Local()))
        {
            AssertRefused(
                await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                    client.GetAsync(server.Uri("/"))
                ),
                GuardedRefusal.NonPublicAddress
            );
        }
        Assert.Equal(1, server.Connections);
    }

    [Fact]
    public async Task Any_resolver_failure_has_no_address()
    {
        var network = new Network
        {
            Failure = new ArgumentOutOfRangeException("hostName"),
        };
        using HttpClient client = network.Create(new GuardedHttpOptions());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NoAddress
        );
    }

    [Fact]
    public async Task A_host_over_253_characters_is_refused_before_the_network()
    {
        // Labels of 49 characters and a dot, ending in ".test".
        string Host(int length) =>
            string.Concat(Enumerable.Repeat(new string('a', 49) + ".", 6))[
                ..(length - 5)
            ] + ".test";
        Assert.Equal(253, Host(253).Length);
        var network = new Network();
        using HttpClient client = network.Create(new GuardedHttpOptions());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://" + Host(254) + "/"))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);

        // The longest name passes the checks and reaches the resolver.
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://" + Host(253) + "/"))
            ),
            GuardedRefusal.NoAddress
        );
        Assert.Equal(1, network.Resolutions);
    }

    [Fact]
    public async Task AllowList_cancellation_follows_the_caller_token()
    {
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient waiting = network.Create(
            Local(options =>
            {
                options.Destinations = GuardedDestinations.AllowList;
                options.AllowAsync = async (_, cancellationToken) =>
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                    return true;
                };
            })
        );
        using var cancelled = new CancellationTokenSource(
            TimeSpan.FromMilliseconds(100)
        );
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            waiting.GetAsync(
                new Uri("http://service.example.test:8080/"),
                cancelled.Token
            )
        );

        // A cancellation the caller did not ask for refuses the request.
        using HttpClient throwing = network.Create(
            Local(options =>
            {
                options.Destinations = GuardedDestinations.AllowList;
                options.AllowAsync = (_, _) =>
                    throw new OperationCanceledException();
            })
        );
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                throwing.GetAsync(new Uri("http://service.example.test:8080/"))
            ),
            GuardedRefusal.NotAllowed
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Fact]
    public async Task IPv4Only_connects_to_a_mapped_answer_as_ipv4()
    {
        using var server = new LocalServer(_ => Ok("mapped"));
        var network = new Network(IPAddress.Loopback.MapToIPv6())
        {
            Admit = _ => true,
        };
        using HttpClient client = network.Create(
            Local(options =>
                options.AddressFamilies = GuardedAddressFamilies.IPv4Only
            )
        );

        using HttpResponseMessage response = await client.GetAsync(
            server.Uri("/")
        );

        Assert.Equal("mapped", await response.Content.ReadAsStringAsync());
        Assert.Equal(new[] { IPAddress.Loopback }, network.Connects);
    }

    [Fact]
    public async Task AllowList_asks_the_callback_for_every_request()
    {
        using var server = new LocalServer(_ => Ok("allowed"));
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };

        Func<
            HttpRequestMessage,
            CancellationToken,
            ValueTask<bool>
        >[] refusals =
        [
            Allow(false),
            (_, _) => throw new InvalidOperationException("registry down"),
            async (_, _) =>
            {
                await Task.Yield();
                throw new InvalidOperationException("registry down");
            },
        ];
        foreach (
            Func<
                HttpRequestMessage,
                CancellationToken,
                ValueTask<bool>
            > refuse in refusals
        )
        {
            using HttpClient client = network.Create(
                Local(options =>
                {
                    options.Destinations = GuardedDestinations.AllowList;
                    options.AllowAsync = refuse;
                })
            );
            AssertRefused(
                await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                    client.GetAsync(server.Uri("/"))
                ),
                GuardedRefusal.NotAllowed
            );
        }
        Assert.Equal(0, network.Resolutions);

        Uri? asked = null;
        using HttpClient allowed = network.Create(
            Local(options =>
            {
                options.Destinations = GuardedDestinations.AllowList;
                options.AllowAsync = (request, _) =>
                {
                    asked = request.RequestUri;
                    return ValueTask.FromResult(true);
                };
            })
        );
        using HttpResponseMessage response = await allowed.GetAsync(
            server.Uri("/hook")
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(server.Uri("/hook"), asked);
    }

    [Fact]
    public async Task Address_families_choose_the_candidates()
    {
        using var server = new LocalServer(_ => Ok("v4"));
        IPAddress[] both = [IPAddress.IPv6Loopback, IPAddress.Loopback];

        var v4 = new Network(both) { Admit = _ => true };
        using (
            HttpClient client = v4.Create(
                Local(options =>
                    options.AddressFamilies = GuardedAddressFamilies.IPv4Only
                )
            )
        )
        {
            using HttpResponseMessage response = await client.GetAsync(
                server.Uri("/")
            );
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }
        Assert.Equal(new[] { IPAddress.Loopback }, v4.Connects);

        var v6 = new Network(both) { Admit = _ => true };
        using (
            HttpClient client = v6.Create(
                Local(options =>
                    options.AddressFamilies = GuardedAddressFamilies.IPv6Only
                )
            )
        )
        {
            AssertRefused(
                await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                    client.GetAsync(server.Uri("/"))
                ),
                GuardedRefusal.Unreachable
            );
        }
        Assert.Equal(new[] { IPAddress.IPv6Loopback }, v6.Connects);

        var none = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient only6 = none.Create(
            Local(options =>
                options.AddressFamilies = GuardedAddressFamilies.IPv6Only
            )
        );
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                only6.GetAsync(server.Uri("/"))
            ),
            GuardedRefusal.NoAddress
        );
        Assert.Empty(none.Connects);
    }

    // A system without IPv6 has no socket for the first address.
    [Fact]
    public async Task An_address_of_a_family_the_system_lacks_is_passed_over()
    {
        var connected = new List<IPAddress>();
        var settings = new GuardedConnectSettings
        {
            Refuse = reason => new GuardedDestinationException(reason),
            Resolve = (_, _) =>
                Task.FromResult<IPAddress[]>([
                    IPAddress.Parse("2606:4700::1"),
                    IPAddress.Loopback,
                ]),
            CreateSocket = family =>
                family == AddressFamily.InterNetworkV6
                    ? throw new SocketException(
                        (int)SocketError.AddressFamilyNotSupported
                    )
                    : new Socket(family, SocketType.Stream, ProtocolType.Tcp),
            Connect = (socket, endpoint, cancellationToken) =>
            {
                connected.Add(endpoint.Address);
                return socket.ConnectAsync(endpoint, cancellationToken);
            },
        };
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        await using Stream stream = await GuardedConnector.ConnectAsync(
            settings,
            new DnsEndPoint(
                "hooks.example.com",
                ((IPEndPoint)listener.LocalEndpoint).Port
            ),
            CancellationToken.None
        );

        Assert.Equal([IPAddress.Loopback], connected);
    }

    [Fact]
    public async Task MaximumCandidates_stops_after_that_many_addresses()
    {
        using var server = new LocalServer(_ => Ok("third"));
        IPAddress[] answers =
        [
            IPAddress.IPv6Loopback,
            IPAddress.IPv6Loopback,
            IPAddress.Loopback,
        ];

        var two = new Network(answers) { Admit = _ => true };
        using (
            HttpClient client = two.Create(
                Local(options => options.MaximumCandidates = 2)
            )
        )
        {
            AssertRefused(
                await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                    client.GetAsync(server.Uri("/"))
                ),
                GuardedRefusal.Unreachable
            );
        }
        Assert.Equal(2, two.Connects.Count);
        Assert.Equal(0, server.Connections);

        var three = new Network(answers) { Admit = _ => true };
        using HttpClient reaches = three.Create(
            Local(options => options.MaximumCandidates = 3)
        );
        using HttpResponseMessage response = await reaches.GetAsync(
            server.Uri("/")
        );
        Assert.Equal("third", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Each_candidate_gets_its_own_connect_timeout()
    {
        using var server = new LocalServer(_ => Ok("second"));
        IPAddress blackhole = IPAddress.Parse("192.0.2.1");
        var network = new Network(blackhole, IPAddress.Loopback)
        {
            Admit = _ => true,
            Hang = blackhole,
        };
        // The first candidate never answers. Its own timeout ends it and the
        // second is tried; without one, the request waits for Timeout and
        // fails.
        using HttpClient client = network.Create(
            Local(options =>
            {
                options.ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(5);
                options.Timeout = TimeSpan.FromSeconds(60);
            })
        );

        using HttpResponseMessage response = await client.GetAsync(
            server.Uri("/")
        );

        Assert.Equal("second", await response.Content.ReadAsStringAsync());
        Assert.Equal(new[] { blackhole, IPAddress.Loopback }, network.Connects);
        Assert.True(network.HangCancelled);
    }

    [Fact]
    public async Task Candidates_that_all_hang_are_unreachable()
    {
        IPAddress blackhole = IPAddress.Parse("192.0.2.1");
        var network = new Network(blackhole, blackhole)
        {
            Admit = _ => true,
            Hang = blackhole,
        };
        // Both candidates never answer. The handler's connect timeout ends
        // one candidate timeout after the last one's, so the guarded refusal
        // reaches the caller and not the handler's own timeout.
        using HttpClient client = network.Create(
            Local(options =>
            {
                options.MaximumCandidates = 2;
                options.ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(15);
                options.Timeout = TimeSpan.FromSeconds(60);
            })
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("http://service.example.test/"))
            ),
            GuardedRefusal.Unreachable
        );
        Assert.Equal(new[] { blackhole, blackhole }, network.Connects);
    }

    [Fact]
    public async Task A_redirect_is_returned_and_never_followed()
    {
        int requests = 0;
        using var server = new LocalServer(port =>
            Interlocked.Increment(ref requests) == 1
                ? "HTTP/1.1 302 Found\r\nLocation: http://service.example.test:"
                    + port
                    + "/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                : Ok("followed")
        );
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient client = network.Create(Local());

        using HttpResponseMessage response = await client.GetAsync(
            server.Uri("/")
        );

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(1, Volatile.Read(ref requests));
    }

    [Theory]
    [InlineData(GuardedOverflow.Truncate, 11)]
    [InlineData(GuardedOverflow.Fail, 11)]
    [InlineData(GuardedOverflow.Truncate, 64)]
    public async Task A_body_within_the_limit_is_returned_whole(
        GuardedOverflow overflow,
        int limit
    )
    {
        using var server = new LocalServer(_ => KeepAliveOk("0123456789a"))
        {
            KeepAlive = true,
        };
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient client = network.Create(
            Local(options =>
            {
                options.MaximumResponseBytes = limit;
                options.ResponseOverflow = overflow;
            })
        );

        for (int request = 0; request < 2; request++)
        {
            using HttpResponseMessage response = await client.GetAsync(
                server.Uri("/")
            );
            Assert.Equal(
                "0123456789a",
                await response.Content.ReadAsStringAsync()
            );
            Assert.Equal(11, response.Content.Headers.ContentLength);
            Assert.Equal(
                "text/plain",
                response.Content.Headers.ContentType?.MediaType
            );
        }
        // A body read to its end leaves the connection in the pool.
        Assert.Equal(1, server.Connections);
    }

    [Theory]
    [InlineData(10)]
    [InlineData(0)]
    public async Task A_longer_body_is_truncated_and_its_connection_closed(
        int limit
    )
    {
        // Larger than the handler buffers, so part of it is still unread.
        string body = new('x', 256 * 1024);
        using var server = new LocalServer(_ => KeepAliveOk(body))
        {
            KeepAlive = true,
        };
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient client = network.Create(
            Local(options =>
            {
                options.MaximumResponseBytes = limit;
                options.ResponseOverflow = GuardedOverflow.Truncate;
            })
        );

        for (int request = 1; request <= 2; request++)
        {
            using HttpResponseMessage response = await client.GetAsync(
                server.Uri("/")
            );
            Assert.Equal(
                body[..limit],
                await response.Content.ReadAsStringAsync()
            );
            Assert.Equal(limit, response.Content.Headers.ContentLength);
            Assert.Equal(
                "text/plain",
                response.Content.Headers.ContentType?.MediaType
            );
            // The rest of the body is dropped with the connection, so the
            // next request opens a new one.
            Assert.Equal(request, server.Connections);
        }
    }

    [Fact]
    public async Task A_body_one_byte_over_the_limit_fails_in_fail_mode()
    {
        using var server = new LocalServer(_ => Ok("0123456789a"));
        var network = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient client = network.Create(
            Local(options =>
            {
                options.MaximumResponseBytes = 10;
                options.ResponseOverflow = GuardedOverflow.Fail;
            })
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(server.Uri("/"))
            ),
            GuardedRefusal.Overflow
        );
    }

    [Theory]
    [InlineData("https://93.184.216.34/")]
    [InlineData("https://93.184.216.200/")]
    [InlineData("https://[::ffff:93.184.216.34]/")]
    [InlineData("https://[2606:2800:220:1::1]/")]
    public async Task A_denied_ip_literal_is_refused_before_the_network(
        string target
    )
    {
        var network = new Network();
        using HttpClient client = network.Create(Denying());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri(target))
            ),
            GuardedRefusal.Url
        );
        Assert.Equal(0, network.Resolutions);
    }

    [Theory]
    [InlineData("93.184.216.34")]
    [InlineData("93.184.216.1")]
    [InlineData("::ffff:93.184.216.34")]
    [InlineData("2606:2800:220:1::1")]
    public async Task A_name_resolving_to_a_denied_address_is_refused_before_connect(
        string address
    )
    {
        var network = new Network(
            IPAddress.Parse("1.1.1.1"),
            IPAddress.Parse(address)
        );
        using HttpClient client = network.Create(Denying());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task An_address_outside_the_denials_is_still_connected_to()
    {
        var network = new Network(IPAddress.Parse("93.184.217.1"));
        using HttpClient client = network.Create(Denying());

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.Unreachable
        );
        Assert.Equal(
            new[] { IPAddress.Parse("93.184.217.1") },
            network.Connects
        );
    }

    [Fact]
    public async Task The_deny_callback_sees_each_address_as_the_rule_reads_it()
    {
        var seen = new List<IPAddress>();
        var network = new Network(
            IPAddress.Parse("::ffff:93.184.216.34"),
            IPAddress.Parse("2606:2800:220:1::1")
        );
        using HttpClient client = network.Create(
            new GuardedHttpOptions
            {
                DenyAddress = address =>
                {
                    lock (seen)
                    {
                        seen.Add(address);
                    }
                    return address.Equals(
                        IPAddress.Parse("2606:2800:220:1::1")
                    );
                },
            }
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Contains(IPAddress.Parse("93.184.216.34"), seen);
        Assert.DoesNotContain(IPAddress.Parse("::ffff:93.184.216.34"), seen);
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task A_deny_callback_that_throws_refuses()
    {
        var network = new Network(IPAddress.Parse("93.184.216.34"));
        using HttpClient client = network.Create(
            new GuardedHttpOptions
            {
                DenyAddress = _ => throw new InvalidOperationException(),
            }
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://93.184.216.34/"))
            ),
            GuardedRefusal.Url
        );
        Assert.Empty(network.Connects);
    }

    [Theory]
    [InlineData("10.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("fd00::1")]
    public async Task Denials_never_admit_an_address_the_rule_refuses(
        string address
    )
    {
        var network = new Network(IPAddress.Parse(address));
        using HttpClient client = network.Create(
            new GuardedHttpOptions
            {
                DeniedNetworks = [IPNetwork.Parse("93.184.216.0/24")],
                DenyAddress = _ => false,
            }
        );

        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(new Uri("https://service.example.test/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                client.GetAsync(
                    new Uri(
                        "https://" + Literal(IPAddress.Parse(address)) + "/"
                    )
                )
            ),
            GuardedRefusal.Url
        );
        Assert.Empty(network.Connects);
    }

    [Fact]
    public async Task Denials_apply_on_top_of_an_admit_that_lets_loopback_through()
    {
        using var server = new LocalServer(_ => Ok("open"));
        var denied = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient refusing = denied.Create(
            Local(options =>
                options.DeniedNetworks = [IPNetwork.Parse("127.0.0.1/32")]
            )
        );
        AssertRefused(
            await Assert.ThrowsAsync<GuardedDestinationException>(() =>
                refusing.GetAsync(server.Uri("/"))
            ),
            GuardedRefusal.NonPublicAddress
        );
        Assert.Empty(denied.Connects);

        var open = new Network(IPAddress.Loopback) { Admit = _ => true };
        using HttpClient reaching = open.Create(
            Local(options =>
                options.DeniedNetworks = [IPNetwork.Parse("10.0.0.0/8")]
            )
        );
        using HttpResponseMessage response = await reaching.GetAsync(
            server.Uri("/")
        );
        Assert.Equal("open", await response.Content.ReadAsStringAsync());
    }

    private static GuardedHttpOptions Denying() =>
        new()
        {
            DeniedNetworks =
            [
                IPNetwork.Parse("93.184.216.0/24"),
                IPNetwork.Parse("2606:2800::/32"),
            ],
        };

    private static GuardedHttpOptions SingleLabel(
        Action<GuardedHttpOptions>? configure = null
    )
    {
        var options = new GuardedHttpOptions
        {
            PrivateNetwork = GuardedPrivateNetwork.AllowPrivate,
            AllowSingleLabelNames = true,
        };
        configure?.Invoke(options);
        return options;
    }

    private static string Literal(IPAddress address) =>
        address.AddressFamily == AddressFamily.InterNetworkV6
            ? "[" + address + "]"
            : address.ToString();

    private static Func<
        HttpRequestMessage,
        CancellationToken,
        ValueTask<bool>
    > Allow(bool answer) => (_, _) => ValueTask.FromResult(answer);

    private static GuardedHttpOptions Local(
        Action<GuardedHttpOptions>? configure = null
    )
    {
        var options = new GuardedHttpOptions
        {
            RequireHttps = false,
            AllowedPorts = [],
            // The widest limits, so a loaded machine never times out a
            // test that is not about timeouts.
            ConnectTimeoutPerCandidate = TimeSpan.FromSeconds(30),
            Timeout = TimeSpan.FromSeconds(120),
        };
        configure?.Invoke(options);
        return options;
    }

    private static string KeepAliveOk(string body) =>
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + Encoding.ASCII.GetByteCount(body)
        + "\r\n\r\n"
        + body;

    private static string Ok(string body) =>
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + Encoding.ASCII.GetByteCount(body)
        + "\r\nConnection: close\r\n\r\n"
        + body;

    private static void AssertRefused(
        GuardedDestinationException error,
        GuardedRefusal reason
    )
    {
        Assert.Equal(Message, error.Message);
        Assert.Equal(reason, error.Reason);
        Assert.Null(error.InnerException);
    }

    // A resolver and connector in place of DNS and the socket connect.
    internal sealed class Network(params IPAddress[] answers)
    {
        private int _resolutions;

        public Func<IPAddress, bool>? Admit { get; init; }

        public IPAddress[]? Later { get; init; }

        public IPAddress? Hang { get; init; }

        public Exception? Failure { get; init; }

        public List<IPAddress> Connects { get; } = [];

        public List<string> Hosts { get; } = [];

        public bool HangCancelled { get; private set; }

        public int Resolutions => Volatile.Read(ref _resolutions);

        public HttpClient Create(GuardedHttpOptions options) =>
            GuardedHttpClientFactory.Create(options, settings =>
                settings with
                {
                    Admit = Admit ?? settings.Admit,
                    Resolve = ResolveAsync,
                    Connect = ConnectAsync,
                }
            );

        private Task<IPAddress[]> ResolveAsync(
            string host,
            CancellationToken cancellationToken
        )
        {
            int count = Interlocked.Increment(ref _resolutions);
            lock (Hosts)
            {
                Hosts.Add(host);
            }
            return Failure is not null
                ? Task.FromException<IPAddress[]>(Failure)
                : Task.FromResult(
                    count > 1 && Later is not null ? Later : answers
                );
        }

        private async ValueTask ConnectAsync(
            Socket socket,
            IPEndPoint endpoint,
            CancellationToken cancellationToken
        )
        {
            lock (Connects)
            {
                Connects.Add(endpoint.Address);
            }
            if (endpoint.Address.Equals(Hang))
            {
                try
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                catch (OperationCanceledException)
                {
                    HangCancelled = true;
                    throw;
                }
            }
            if (Admit is null)
            {
                throw new SocketException((int)SocketError.ConnectionRefused);
            }
            await socket.ConnectAsync(endpoint, cancellationToken);
        }
    }

    // A one-shot HTTP/1.1 server on 127.0.0.1 that answers each connection
    // with the text the callback gives for its port, then closes it.
    internal sealed class LocalServer : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
        private readonly CancellationTokenSource _stop = new();
        private readonly Task _loop;
        private int _connections;

        public int Port { get; }

        public int Connections => Volatile.Read(ref _connections);

        // The request line and the headers of each request.
        public ConcurrentQueue<string> Heads { get; } = new();

        public bool KeepAlive { get; init; }

        public LocalServer(Func<int, string> respond)
        {
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _loop = ServeAsync(respond);
        }

        public Uri Uri(string path) =>
            new("http://service.example.test:" + Port + path);

        public void Dispose()
        {
            _stop.Cancel();
            _listener.Stop();
            try
            {
                _loop.Wait(TimeSpan.FromSeconds(5));
            }
            catch (AggregateException) { }
            _stop.Dispose();
        }

        private async Task ServeAsync(Func<int, string> respond)
        {
            while (!_stop.IsCancellationRequested)
            {
                TcpClient accepted;
                try
                {
                    accepted = await _listener.AcceptTcpClientAsync(
                        _stop.Token
                    );
                }
                catch (Exception) when (_stop.IsCancellationRequested)
                {
                    return;
                }
                Interlocked.Increment(ref _connections);
                try
                {
                    await AnswerAsync(accepted, respond);
                }
                catch (IOException) { }
                catch (SocketException) { }
                catch (OperationCanceledException) { }
                finally
                {
                    accepted.Dispose();
                }
            }
        }

        // Answers every request of a connection while KeepAlive is set,
        // else only the first.
        private async Task AnswerAsync(
            TcpClient accepted,
            Func<int, string> respond
        )
        {
            NetworkStream stream = accepted.GetStream();
            string pending = "";
            byte[] buffer = new byte[4096];
            do
            {
                int end;
                while (
                    (
                        end = pending.IndexOf(
                            "\r\n\r\n",
                            StringComparison.Ordinal
                        )
                    ) < 0
                )
                {
                    int read = await stream.ReadAsync(buffer, _stop.Token);
                    if (read == 0)
                    {
                        return;
                    }
                    pending += Encoding.ASCII.GetString(buffer, 0, read);
                }
                Heads.Enqueue(pending[..end]);
                pending = pending[(end + 4)..];
                await stream.WriteAsync(
                    Encoding.ASCII.GetBytes(respond(Port)),
                    _stop.Token
                );
            } while (KeepAlive);
        }
    }
}
