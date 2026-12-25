using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Kernel.Common;
using Tasselli.Kernel.Webhooks;
using Tasselli.Webhooks;

namespace Tasselli.Integrations.Tests;

public sealed class WebhookContractTests
{
    [Theory]
    [InlineData("invoice.paid", true)]
    [InlineData("invoice.paid.v2", true)]
    [InlineData("Invoice.Paid", false)]
    [InlineData("invoice", false)]
    [InlineData("", false)]
    public void TypeKeysFollowTheNotificationGrammar(string key, bool valid) =>
        Assert.Equal(valid, WebhookKeys.IsType(key));

    [Theory]
    [InlineData("invoice:42:paid", true)]
    [InlineData("tasselli:ping:1", false)]
    [InlineData("TASSELLI:ping:1", false)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("café", false)]
    public void SourceKeysArePrintableAsciiOutsideTheReservedPrefix(
        string key,
        bool valid
    ) => Assert.Equal(valid, WebhookKeys.IsSourceKey(key));

    [Fact]
    public void SourceKeysAreAtMostTwoHundredCharacters()
    {
        Assert.True(WebhookKeys.IsSourceKey(new string('a', 200)));
        Assert.False(WebhookKeys.IsSourceKey(new string('a', 201)));
    }

    [Theory]
    [InlineData("tenant-a", true)]
    [InlineData("tasselli:account", false)]
    [InlineData("", false)]
    public void ScopesAreTenantScopesOnly(string scope, bool valid) =>
        Assert.Equal(valid, WebhookKeys.IsScope(scope));

    [Fact]
    public void ARegistryHoldsTheDeclaredTypesAndTheReservedPing()
    {
        var builder = new WebhookTypeRegistryBuilder();
        builder
            .Type("invoice.paid", type => type.Describe("Paid."))
            .Type("invoice.paid.v1", type =>
                type.Describe("Old.").Deprecated("invoice.paid")
            );
        WebhookTypeRegistry registry = builder.Build();
        Assert.NotNull(registry.Find("invoice.paid"));
        Assert.NotNull(registry.Find(WebhookKeys.PingType));
        Assert.Null(registry.Find("invoice.voided"));
        Assert.Equal(
            ["invoice.paid", "invoice.paid.v1"],
            registry.Declared.Select(type => type.Key)
        );
        Assert.Equal(
            "invoice.paid",
            registry.Find("invoice.paid.v1")!.ReplacedBy
        );
    }

    [Fact]
    public void ATypeUnderTasselliIsRefused() =>
        Assert.Throws<ArgumentException>(() =>
            new WebhookTypeRegistryBuilder().Type("tasselli.invoice", type =>
                type.Describe("No.")
            )
        );

    [Fact]
    public void ATypeDeclaredTwiceIsRefused()
    {
        WebhookTypeRegistryBuilder builder =
            new WebhookTypeRegistryBuilder().Type("invoice.paid", type =>
                type.Describe("Paid.")
            );
        Assert.Throws<ArgumentException>(() =>
            builder.Type("invoice.paid", type => type.Describe("Again."))
        );
    }

    [Fact]
    public void ATypeWithoutADescriptionOrWithAnUndeclaredReplacementFailsTheBuild()
    {
        Assert.Throws<InvalidOperationException>(() =>
            new WebhookTypeRegistryBuilder()
                .Type("invoice.paid", _ => { })
                .Build()
        );
        Assert.Throws<InvalidOperationException>(() =>
            new WebhookTypeRegistryBuilder()
                .Type("invoice.paid", type =>
                    type.Describe("Paid.").Deprecated("invoice.other")
                )
                .Build()
        );
    }

    [Fact]
    public void DescriptionsAndExamplesAreBounded()
    {
        var type = new WebhookTypeBuilder("invoice.paid");
        Assert.Throws<ArgumentException>(() => type.Describe(""));
        Assert.Throws<ArgumentException>(() => type.Describe("a\nb"));
        Assert.Throws<ArgumentException>(() =>
            type.Describe(new string('a', 501))
        );
        using var array = JsonDocument.Parse("[]");
        Assert.Throws<ArgumentException>(() => type.Example(array.RootElement));
        using var big = JsonDocument.Parse(
            "{\"a\":\"" + new string('x', 5000) + "\"}"
        );
        Assert.Throws<ArgumentException>(() => type.Example(big.RootElement));
        using var ok = JsonDocument.Parse("{\"a\":1}");
        type.Describe("Paid.").Example(ok.RootElement);
        Assert.Equal(1, type.Sample!.Value.GetProperty("a").GetInt32());
    }

    [Fact]
    public void TheDefaultOptionsAreValid() =>
        Assert.True(Validate(new WebhookOptions()).Succeeded);

    [Fact]
    public void PerScopeInFlightAtOrAboveParallelismIsRefused()
    {
        Assert.False(
            Validate(
                new WebhookOptions { Parallelism = 4, PerScopeInFlight = 4 }
            ).Succeeded
        );
        Assert.True(
            Validate(
                new WebhookOptions
                {
                    Parallelism = 4,
                    PerScopeInFlight = 3,
                    PerSubscriptionInFlight = 2,
                }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions
                {
                    PerSubscriptionInFlight = 5,
                    PerScopeInFlight = 4,
                }
            ).Succeeded
        );
    }

    [Theory]
    [InlineData(null, true)]
    [InlineData(3, false)]
    [InlineData(4, true)]
    [InlineData(7, true)]
    [InlineData(8, false)]
    public void TheCapOfAGroupIsAtLeastTheOneOfAScopeAndUnderParallelism(
        int? cap,
        bool valid
    ) =>
        Assert.Equal(
            valid,
            Validate(new WebhookOptions { PerGroupInFlight = cap }).Succeeded
        );

    [Fact]
    public void RangesAreChecked()
    {
        Assert.False(
            Validate(
                new WebhookOptions { Timeout = TimeSpan.FromSeconds(31) }
            ).Succeeded
        );
        Assert.False(
            Validate(new WebhookOptions { MaximumDataBytes = 100 }).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions { MaximumSubscriptionsPerScope = 101 }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions { MaximumAge = TimeSpan.FromDays(8) }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions { Retention = TimeSpan.FromHours(48) }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions { DisableAfter = TimeSpan.FromHours(12) }
            ).Succeeded
        );
        Assert.False(
            Validate(new WebhookOptions { AllowedPorts = [0] }).Succeeded
        );
        Assert.False(
            Validate(new WebhookOptions { ProtectionAuthority = " " }).Succeeded
        );
    }

    [Fact]
    public void PrivateNetworkOutsideDevelopmentNeedsADestinationCallback()
    {
        var options = new WebhookOptions { AllowPrivateNetwork = true };
        Assert.False(Validate(options, Environments.Production).Succeeded);
        Assert.True(Validate(options, Environments.Development).Succeeded);
        options.AllowedDestinations = (_, _) => ValueTask.FromResult(true);
        Assert.True(Validate(options, Environments.Production).Succeeded);
    }

    [Fact]
    public async Task TheUrlCheckAppliesTheGuardedRulesAndOneResolution()
    {
        using var receiver = new WebhookTestReceiver(null);
        var network = new WebhookTestNetwork(receiver);
        network.Names["hooks.example.com"] = [WebhookTestNetwork.PublicAddress];
        network.Names["rebind.example.com"] = [IPAddress.Parse("10.0.0.5")];
        network.Names["mixed.example.com"] =
        [
            WebhookTestNetwork.PublicAddress,
            IPAddress.Parse("192.168.1.1"),
        ];
        var checker = new WebhookUrlChecker(
            Options.Create(new WebhookOptions()),
            network
        );
        Assert.True(await Check(checker, "https://hooks.example.com/a?b=1"));
        Assert.False(await Check(checker, "http://hooks.example.com/a"));
        Assert.False(await Check(checker, "https://hooks.example.com:9000/a"));
        Assert.False(
            await Check(checker, "https://user:pw@hooks.example.com/a")
        );
        Assert.False(await Check(checker, "https://hooks.example.com/a#frag"));
        Assert.False(await Check(checker, "https://intranet/a"));
        Assert.False(await Check(checker, "https://billing.internal/a"));
        Assert.False(await Check(checker, "https://printer.local/a"));
        Assert.False(await Check(checker, "https://127.0.0.1/a"));
        Assert.False(await Check(checker, "https://10.1.2.3/a"));
        Assert.False(await Check(checker, "https://[::1]/a"));
        Assert.False(await Check(checker, "https://rebind.example.com/a"));
        Assert.False(await Check(checker, "https://mixed.example.com/a"));
        Assert.False(await Check(checker, "https://missing.example.com/a"));
        Assert.True(await Check(checker, "https://93.184.216.34/a"));
    }

    [Fact]
    public async Task TheDestinationCallbackAndPrivateNetworkOptionsApply()
    {
        using var receiver = new WebhookTestReceiver(null);
        var network = new WebhookTestNetwork(receiver);
        network.Names["a.example.com"] = [WebhookTestNetwork.PublicAddress];
        network.Names["b.example.com"] = [IPAddress.Parse("10.0.0.5")];
        var settings = new WebhookOptions
        {
            AllowPrivateNetwork = true,
            AllowedDestinations = (destination, _) =>
                ValueTask.FromResult(destination.Url.Host == "b.example.com"),
        };
        var checker = new WebhookUrlChecker(Options.Create(settings), network);
        Assert.False(await Check(checker, "https://a.example.com/x"));
        Assert.True(await Check(checker, "https://b.example.com/x"));
        network.Names["c.example.com"] = [IPAddress.Parse("127.0.0.1")];
        settings.AllowedDestinations = (_, _) => ValueTask.FromResult(true);
        Assert.False(await Check(checker, "https://c.example.com/x"));
    }

    [Fact]
    public async Task TheUrlCheckRefusesTheHostsDeniedAddressesAsPrivateOnes()
    {
        using var receiver = new WebhookTestReceiver(null);
        var network = new WebhookTestNetwork(receiver);
        network.Names["hooks.example.com"] = [WebhookTestNetwork.PublicAddress];
        network.Names["egress.example.com"] = [IPAddress.Parse("1.2.3.4")];
        network.Names["mapped.example.com"] =
        [
            IPAddress.Parse("::ffff:1.2.3.9"),
        ];
        network.Names["called.example.com"] =
        [
            IPAddress.Parse("2606:2800:220:1::1"),
        ];
        network.Names["private.example.com"] = [IPAddress.Parse("10.0.0.5")];
        var settings = new WebhookOptions
        {
            DeniedNetworks = [IPNetwork.Parse("1.2.3.0/24")],
            DenyAddress = address =>
                address.Equals(IPAddress.Parse("2606:2800:220:1::1")),
        };
        var checker = new WebhookUrlChecker(Options.Create(settings), network);
        Assert.True(await Check(checker, "https://hooks.example.com/a"));
        Assert.False(await Check(checker, "https://egress.example.com/a"));
        Assert.False(await Check(checker, "https://mapped.example.com/a"));
        Assert.False(await Check(checker, "https://called.example.com/a"));
        Assert.False(await Check(checker, "https://1.2.3.4/a"));
        Assert.False(await Check(checker, "https://[::ffff:1.2.3.4]/a"));
        Assert.False(await Check(checker, "https://private.example.com/a"));
        settings.DenyAddress = _ => throw new InvalidOperationException();
        Assert.False(await Check(checker, "https://hooks.example.com/a"));
        // A denial never opens what the address rule refuses.
        settings.DenyAddress = _ => false;
        Assert.False(await Check(checker, "https://private.example.com/a"));
    }

    [Fact]
    public void DeniedNetworksMustBeSetAndInTheirOwnFamily()
    {
        Assert.True(Validate(new WebhookOptions()).Succeeded);
        Assert.True(
            Validate(
                new WebhookOptions
                {
                    DeniedNetworks = [IPNetwork.Parse("1.2.3.4/32")],
                }
            ).Succeeded
        );
        Assert.False(
            Validate(new WebhookOptions { DeniedNetworks = default }).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions { DeniedNetworks = [default] }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions
                {
                    DeniedNetworks = [IPNetwork.Parse("0.0.0.0/0")],
                }
            ).Succeeded
        );
        Assert.False(
            Validate(
                new WebhookOptions
                {
                    DeniedNetworks = [IPNetwork.Parse("::ffff:1.2.3.0/120")],
                }
            ).Succeeded
        );
    }

    [Fact]
    public void ASecretIsNeverPrintedAndASubscriptionHidesItsUrl()
    {
        var issued = new WebhookSecretIssued(
            Guid.NewGuid(),
            StandardWebhookSigner.GenerateSecret()
        );
        Assert.DoesNotContain(
            "whsec_",
            issued.ToString(),
            StringComparison.Ordinal
        );
        var subscription = new WebhookSubscription(
            Guid.NewGuid(),
            "tenant",
            new Uri("https://hooks.example.com/token-123"),
            [],
            true,
            null,
            WebhookSubscriptionState.Enabled,
            null,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch,
            null,
            null,
            [],
            1
        );
        Assert.DoesNotContain(
            "token-123",
            subscription.ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "payload",
            new WebhookEvent("tenant", "a.b", default, "k").ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ARequestAndADestinationHideTheirUrl()
    {
        var url = new Uri("https://hooks.example.com/in/path-123?token=abc");
        string request = new WebhookSubscriptionRequest(url, [])
        {
            AllTypes = true,
        }.ToString();
        string destination = new WebhookDestination(
            "tenant",
            Guid.NewGuid(),
            url
        ).ToString();
        foreach (string text in new[] { request, destination })
        {
            Assert.DoesNotContain("path-123", text, StringComparison.Ordinal);
            Assert.DoesNotContain("token", text, StringComparison.Ordinal);
            Assert.DoesNotContain(
                "hooks.example.com",
                text,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public void ATypeDescriptionKeepsAcceptingFormatCharacters()
    {
        // The host's own text: only a subscription description refuses them.
        WebhookTypeRegistry registry = new WebhookTypeRegistryBuilder()
            .Type("invoice.paid", type => type.Describe("Paid \u200D invoice."))
            .Build();
        Assert.NotNull(registry.Find("invoice.paid"));
    }

    [Theory]
    [InlineData(WebhookErrors.NotFound, ErrorType.NotFound)]
    [InlineData(WebhookErrors.InvalidUrl, ErrorType.Failure)]
    [InlineData(WebhookErrors.UnknownType, ErrorType.Failure)]
    [InlineData(WebhookErrors.Invalid, ErrorType.Failure)]
    [InlineData(WebhookErrors.LimitReached, ErrorType.Conflict)]
    [InlineData(WebhookErrors.Conflict, ErrorType.Conflict)]
    [InlineData(WebhookErrors.TestPending, ErrorType.Conflict)]
    [InlineData(WebhookErrors.NotRedeliverable, ErrorType.Conflict)]
    [InlineData(WebhookErrors.LastSecret, ErrorType.Conflict)]
    public void AWebhookErrorIsAClientErrorWithTheRouteStatus(
        string code,
        ErrorType type
    )
    {
        Error? client = Assert
            .IsType<IClientErrorException>(
                new WebhookException(code),
                exactMatch: false
            )
            .ClientError;
        Assert.Equal(code, client?.Code);
        Assert.Equal(type, client?.Type);
    }

    [Fact]
    public void AWrongStoreErrorStaysUnexpected() =>
        Assert.Null(new WebhookException(WebhookErrors.WrongStore).ClientError);

    private static Task<bool> Check(WebhookUrlChecker checker, string url) =>
        checker.IsAcceptableAsync("tenant", null, new Uri(url), default);

    private static ValidateOptionsResult Validate(
        WebhookOptions options,
        string environment = "Production"
    ) =>
        new WebhookOptionsValidator(new FakeEnvironment(environment)).Validate(
            null,
            options
        );

    private sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;

        public string ApplicationName { get; set; } = "test";

        public string ContentRootPath { get; set; } = "/";

        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider { get; set; } =
            null!;
    }
}
