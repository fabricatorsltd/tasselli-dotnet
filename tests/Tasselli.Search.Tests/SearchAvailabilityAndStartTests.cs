#pragma warning disable CA2000 // The using declaration owns the harness; the analyzer cannot follow the fluent chain that builds it.
using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Scoping;
using Tasselli.Application.Search;
using Tasselli.Infrastructure.Search;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

public sealed class SearchAvailabilityTests
{
    [Fact]
    public async Task AProviderAvailabilityLeavesOutIsNeverConstructedCalledOrNamed()
    {
        using MeterSink meters = new();
        const string canary = "connector-canary-77";
        Availability availability = new() { Enabled = ["orders"] };
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .Provider<TagB>(new(canary, ["customers.read"], ["customer"]))
            .StartAsync();
        h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Equal("1", Assert.Single(answer.Results).Id);
        Assert.Empty(answer.Incomplete);
        Assert.Equal(0, h.Scripts.Of<TagB>().Constructed);
        Assert.DoesNotContain(canary, h.Logs.All, StringComparison.Ordinal);
        Assert.DoesNotContain(
            canary,
            meters.Everything,
            StringComparison.Ordinal
        );
        // One call per request, with only the allowed ids in catalog order.
        string[] asked = Assert.Single(availability.Asked);
        Assert.Equal(["orders", canary], asked);
    }

    [Fact]
    public async Task AvailabilityIsAskedOnlyAboutAllowedProvidersAndExtraIdsAreIgnored()
    {
        Availability availability = new()
        {
            Enabled = ["orders", "customers", "invoices", "never-registered"],
        };
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Standard()
            .StartAsync();
        h.Permissions.Granted.Remove("invoices.read");

        await h.SearchAsync("example");

        Assert.Equal(
            ["orders", "customers"],
            Assert.Single(availability.Asked)
        );
        // invoices is allowed by availability's answer but forbidden: not run.
        Assert.Equal(0, h.Scripts.Of<TagC>().Constructed);
        Assert.Equal(1, h.Scripts.Of<TagA>().Calls);
    }

    [Fact]
    public async Task AProviderTurnedOffAndOnBetweenTwoRequestsFollows()
    {
        Availability availability = new() { Enabled = ["orders"] };
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .StartAsync();

        await h.SearchAsync("example");
        availability.Enabled = [];
        await h.SearchAsync("example");
        availability.Enabled = ["orders"];
        await h.SearchAsync("example");

        Assert.Equal(2, h.Scripts.Of<TagA>().Calls);
        Assert.Equal(2, h.Scripts.Of<TagA>().Constructed);
    }

    [Fact]
    public async Task WithNoAvailabilityRegisteredEveryAllowedProviderRuns()
    {
        await using SearchHarness h = await new SearchHarness()
            .Standard()
            .StartAsync();

        await h.SearchAsync("example");

        Assert.Equal(1, h.Scripts.Of<TagA>().Calls);
        Assert.Equal(1, h.Scripts.Of<TagB>().Calls);
        Assert.Equal(1, h.Scripts.Of<TagC>().Calls);
    }

    [Fact]
    public async Task AnEmptySetAnswersAnEmptySuccessWithNoProviderConstructed()
    {
        Availability availability = new() { Enabled = [] };
        await using SearchHarness h = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Standard()
            .StartAsync();

        SearchAnswer answer = await h.SearchAsync("example");

        Assert.Empty(answer.Results);
        Assert.Empty(answer.Incomplete);
        Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
        Assert.Single(availability.Asked);
    }

    [Fact]
    public async Task AnAvailabilityThatThrowsReturnsNullOrTimesOutAnswersUnavailable()
    {
        foreach (
            Func<Availability, Availability> fault in new Func<
                Availability,
                Availability
            >[]
            {
                a =>
                {
                    a.Fault = (_, _) =>
                        throw new InvalidOperationException("x");
                    return a;
                },
                a =>
                {
                    a.ReturnNull = true;
                    return a;
                },
                a =>
                {
                    // Ignores its token: only the authorization timeout ends
                    // the wait.
                    a.Fault = async (_, _) =>
                    {
                        await Task.Delay(
                            Timeout.Infinite,
                            CancellationToken.None
                        );
                        return [];
                    };
                    return a;
                },
            }
        )
        {
            Availability availability = fault(new() { Enabled = ["orders"] });
            await using SearchHarness h = await new SearchHarness(
                o => o.AuthorizationTimeout = TimeSpan.FromMilliseconds(200),
                services =>
                    services.AddSingleton<ISearchProviderAvailability>(
                        availability
                    )
            )
                .Standard()
                .StartAsync();

            SearchException error = await Assert.ThrowsAsync<SearchException>(
                () =>
                    h.SearchAsync("example")
            );

            Assert.Equal(SearchErrors.Unavailable, error.Code);
            Assert.Equal(0, h.Scripts.Of<TagA>().Constructed);
        }
    }

    [Fact]
    public async Task AvailabilityIsNotAskedWhenNothingIsAllowedOrAPermissionCheckFails()
    {
        Availability availability = new() { Enabled = ["orders"] };
        await using SearchHarness none = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Standard()
            .StartAsync();
        none.Permissions.Granted.Clear();

        await none.SearchAsync("example");

        Assert.Empty(availability.Asked);

        await using SearchHarness failing = await new SearchHarness(
            services: services =>
                services.AddSingleton<ISearchProviderAvailability>(availability)
        )
            .Standard()
            .StartAsync();
        failing.Permissions.Fault = (_, _) =>
            throw new InvalidOperationException("x");
        await Assert.ThrowsAsync<SearchException>(() =>
            failing.SearchAsync("example")
        );

        Assert.Empty(availability.Asked);
    }

    internal sealed class Availability : ISearchProviderAvailability
    {
        public string[] Enabled { get; set; } = [];

        public bool ReturnNull { get; set; }

        public Func<
            IReadOnlyCollection<string>,
            CancellationToken,
            Task<string[]>
        >? Fault { get; set; }

        public ConcurrentQueue<string[]> Asked { get; } = [];

        public async ValueTask<IReadOnlySet<string>> GetEnabledAsync(
            WorkScope scope,
            IReadOnlyCollection<string> providerIds,
            CancellationToken cancellationToken
        )
        {
            Asked.Enqueue([.. providerIds]);
            if (Fault is not null)
            {
                return new HashSet<string>(
                    await Fault(providerIds, cancellationToken)
                );
            }
            return ReturnNull
                ? null!
                : new HashSet<string>(Enabled, StringComparer.Ordinal);
        }
    }
}

public sealed class SearchStartTests
{
    [Fact]
    public async Task AMissingPermissionIdFailsTheStart()
    {
        await using SearchHarness h = new SearchHarness().Provider<TagA>(
            new("orders", ["orders.reed"], ["order"])
        );
        Assert.Contains(
            "PermissionCatalog",
            (await FailsAsync(h)).Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ADuplicateProviderIdFailsTheStart()
    {
        await using SearchHarness h = new SearchHarness()
            .Provider<TagA>(Descriptor("orders", "orders.read", "order"))
            .Provider<TagB>(Descriptor("orders", "customers.read", "customer"));
        Assert.Contains(
            "twice",
            (await FailsAsync(h)).Message,
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("Bad Id")]
    [InlineData("1orders")]
    [InlineData("")]
    public async Task AnInvalidProviderIdFailsTheStart(string id)
    {
        await using SearchHarness h = new SearchHarness().Provider<TagA>(
            new(id, ["orders.read"], ["order"])
        );
        await FailsAsync(h);
    }

    [Fact]
    public async Task ABadDescriptorFailsTheStart()
    {
        foreach (
            SearchProviderDescriptor descriptor in new SearchProviderDescriptor[]
            {
                new("p", [], ["order"]),
                new("p", ["orders.read"], []),
                new("p", ["orders.read"], ["Bad Type"]),
                new("p", [.. Enumerable.Repeat("orders.read", 9)], ["order"]),
                new(
                    "p",
                    ["orders.read"],
                    [.. Enumerable.Range(0, 17).Select(n => "t" + n)]
                ),
                new("p", ["orders.read"], ["order"])
                {
                    Timeout = TimeSpan.FromMilliseconds(50),
                },
                new("p", ["orders.read"], ["order"])
                {
                    Timeout = TimeSpan.FromSeconds(16),
                },
            }
        )
        {
            await using SearchHarness h = new SearchHarness().Provider<TagA>(
                descriptor
            );
            await FailsAsync(h);
        }
    }

    [Fact]
    public async Task MoreThan32ProvidersOrSixteenInterpretersFailTheStart()
    {
        await using SearchHarness providers = new(services: services =>
        {
            for (int index = 0; index < 33; index++)
            {
                services.AddTasselliSearchProvider<ScriptedProvider<TagA>>(
                    new("p" + index, ["orders.read"], ["order"])
                );
            }
        });
        await FailsAsync(providers);

        await using SearchHarness interpreters = new(services: services =>
        {
            services.AddSingleton<ISearchInterpreter>(new Fixed("a0", 0));
            for (int index = 1; index < 17; index++)
            {
                services.AddSingleton<ISearchInterpreter>(
                    new Fixed("a" + index, index)
                );
            }
        });
        await FailsAsync(interpreters);
    }

    [Fact]
    public async Task ADuplicateOrInvalidInterpreterIdFailsTheStart()
    {
        await using SearchHarness duplicate = new(services: services =>
        {
            services.AddSingleton<ISearchInterpreter>(new Fixed("same", 0));
            services.AddSingleton<ISearchInterpreter>(new Fixed("same", 1));
        });
        await FailsAsync(duplicate);

        await using SearchHarness invalid = new(services: services =>
            services.AddSingleton<ISearchInterpreter>(new Fixed("Bad Id", 0))
        );
        await FailsAsync(invalid);
    }

    [Fact]
    public async Task AnUnknownWeightOrProviderTimeoutKeyFailsTheStart()
    {
        await using SearchHarness weight = new SearchHarness(o =>
            o.Weights["nope"] = 2
        ).Provider<TagA>(Descriptor("orders", "orders.read", "order"));
        Assert.Contains(
            "Weights",
            (await FailsAsync(weight)).Message,
            StringComparison.Ordinal
        );

        await using SearchHarness timeout = new SearchHarness(o =>
            o.ProviderTimeouts["nope"] = TimeSpan.FromSeconds(1)
        ).Provider<TagA>(Descriptor("orders", "orders.read", "order"));
        Assert.Contains(
            "ProviderTimeouts",
            (await FailsAsync(timeout)).Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnOptionOutOfRangeFailsTheStart()
    {
        await using SearchHarness h = new SearchHarness(o =>
            o.MaximumResults = 500
        ).Provider<TagA>(Descriptor("orders", "orders.read", "order"));
        Assert.Contains(
            "MaximumResults",
            (await FailsAsync(h)).Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AMissingAuthorizationFailsTheStartWithoutResolvingTheScopedChecker()
    {
        ServiceCollection services = new();
        services.AddLogging();
        services.AddTasselliSearch();
        await using ServiceProvider provider = services.BuildServiceProvider(
            validateScopes: true
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            {
                foreach (
                    Microsoft.Extensions.Hosting.IHostedLifecycleService service in provider
                        .GetServices<Microsoft.Extensions.Hosting.IHostedService>()
                        .OfType<Microsoft.Extensions.Hosting.IHostedLifecycleService>()
                )
                {
                    await service.StartingAsync(default);
                }
            });
        Assert.Contains(
            "AddTasselliAuthorization",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARegisteredCatalogStartsAndTheDefaultsAreValid()
    {
        await using SearchHarness h = await new SearchHarness(o =>
        {
            o.Weights["orders"] = 1.2;
            o.ProviderTimeouts["orders"] = TimeSpan.FromMilliseconds(800);
        }).Standard().StartAsync();

        Assert.Empty(await h.SearchAsyncEmpty());
    }

    // Absent any registration, a host sees no search service at all.
    [Fact]
    public void ADefaultHostRegistersNoSearchOrUsageServices()
    {
        ServiceCollection services = new();
        services.AddLogging();
        using ServiceProvider provider = services.BuildServiceProvider();

        Assert.Null(provider.GetService<ISearch>());
        Assert.Empty(
            provider.GetServices<Microsoft.Extensions.Hosting.IHostedService>()
        );
        Assert.DoesNotContain(services, item =>
            item.ServiceType.Namespace is { } ns
            && (
                ns.StartsWith(
                    "Tasselli.Application.Search",
                    StringComparison.Ordinal
                )
                || ns.StartsWith(
                    "Tasselli.Application.Usage",
                    StringComparison.Ordinal
                )
            )
        );
    }

    private static async Task<InvalidOperationException> FailsAsync(
        SearchHarness h
    ) =>
        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await h.StartAsync()
        );

    private sealed class Fixed(string id, int order) : ISearchInterpreter
    {
        public string Id => id;

        public int Order => order;

        public IEnumerable<SearchFilter> Interpret(
            string text,
            System.Globalization.CultureInfo culture
        ) => [];
    }
}

internal static class HarnessExtensions
{
    public static async Task<IReadOnlyList<SearchResult>> SearchAsyncEmpty(
        this SearchHarness harness
    ) => (await harness.SearchAsync("example")).Results;
}
