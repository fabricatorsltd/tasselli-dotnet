using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

public sealed class AccessCountryCacheTests
{
    private const string Office = "203.0.113.10";

    [Fact]
    public async Task AnAddressIsResolvedOnceForTenMinutes()
    {
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            FixedClock clock,
            _
        ) = Cached();

        Assert.Equal("IT", await Ask(resolver, Office));
        clock.Current = Now.AddMinutes(9).AddSeconds(59);
        Assert.Equal("IT", await Ask(resolver, Office));
        Assert.Equal(1, inner.Calls);

        clock.Current = Now.AddMinutes(10);
        Assert.Equal("IT", await Ask(resolver, Office));
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task ANoCountryAnswerIsCached()
    {
        (CachedCountryResolver resolver, FakeResolver inner, _, _) = Cached(_ =>
            ValueTask.FromResult<string?>(null)
        );

        Assert.Null(await Ask(resolver, Office));
        Assert.Null(await Ask(resolver, Office));

        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public async Task AFailedResolutionIsNeverCached()
    {
        bool failing = true;
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            _,
            AccessCountryCache cache
        ) = Cached(_ =>
            failing
                ? throw new InvalidOperationException("down")
                : ValueTask.FromResult<string?>("IT")
        );

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await Ask(resolver, Office)
        );
        Assert.Equal(0, cache.Count);

        failing = false;
        Assert.Equal("IT", await Ask(resolver, Office));
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task AnAnswerAfterTheBudgetRanOutIsNotStored()
    {
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            _,
            AccessCountryCache cache
        ) = Cached();
        using CancellationTokenSource spent = new();
        await spent.CancelAsync();

        Assert.Equal("IT", await Ask(resolver, Office, spent.Token));

        Assert.Equal(0, cache.Count);
        Assert.Equal("IT", await Ask(resolver, Office));
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task EachIpv4AddressHasItsOwnEntry()
    {
        (CachedCountryResolver resolver, FakeResolver inner, _, _) = Cached();

        _ = await Ask(resolver, "203.0.113.10");
        _ = await Ask(resolver, "203.0.113.11");
        _ = await Ask(resolver, "203.0.113.10");

        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task AnIpv6SixtyFourSharesOneEntry()
    {
        (CachedCountryResolver resolver, FakeResolver inner, _, _) = Cached();

        _ = await Ask(resolver, "2001:db8:1:2::1");
        _ = await Ask(resolver, "2001:db8:1:2:ffff:ffff:ffff:ffff");
        Assert.Equal(1, inner.Calls);

        _ = await Ask(resolver, "2001:db8:1:3::1");
        Assert.Equal(2, inner.Calls);
    }

    [Fact]
    public async Task AnIpv4AddressAndAnIpv6PrefixWithTheSameBitsAreApart()
    {
        (CachedCountryResolver resolver, FakeResolver inner, _, _) = Cached();

        _ = await Ask(resolver, "1.2.3.4");
        _ = await Ask(resolver, "0:0:102:304::");
        _ = await Ask(resolver, "102:304::");

        Assert.Equal(3, inner.Calls);
    }

    [Fact]
    public async Task AFullCacheDropsTheOldestEntryAndNeverGrowsPastItsBound()
    {
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            _,
            AccessCountryCache cache
        ) = Cached(capacity: 3);

        foreach (string address in new[] { "10.0.0.1", "10.0.0.2", "10.0.0.3" })
        {
            _ = await Ask(resolver, address);
        }
        _ = await Ask(resolver, "10.0.0.4");

        Assert.Equal(3, cache.Count);
        Assert.Equal(4, inner.Calls);
        _ = await Ask(resolver, "10.0.0.4");
        _ = await Ask(resolver, "10.0.0.3");
        Assert.Equal(4, inner.Calls);
        _ = await Ask(resolver, "10.0.0.1");
        Assert.Equal(5, inner.Calls);
    }

    [Fact]
    public async Task ExpiredEntriesAreDroppedOnTheNextStoreAndALiveOneStays()
    {
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            FixedClock clock,
            AccessCountryCache cache
        ) = Cached(capacity: 10);
        _ = await Ask(resolver, "10.0.0.1");
        clock.Current = Now.AddMinutes(6);
        _ = await Ask(resolver, "10.0.0.2");
        clock.Current = Now.AddMinutes(11);

        _ = await Ask(resolver, "10.0.0.3");

        Assert.Equal(2, cache.Count);
        _ = await Ask(resolver, "10.0.0.2");
        Assert.Equal(3, inner.Calls);
    }

    [Fact]
    public void AnEntryIsDroppedAtTheInstantItExpires()
    {
        (_, _, FixedClock clock, AccessCountryCache cache) = Cached();
        cache.Set(IPAddress.Parse("10.0.0.1"), "IT");
        clock.Current = Now.Add(AccessCountryCache.Lifetime);

        cache.Set(IPAddress.Parse("10.0.0.2"), "DE");

        Assert.Equal(1, cache.Count);
    }

    [Fact]
    public void AKeyStoredTwiceKeepsTheNewerEntryWhenTheOlderQueueItemLeaves()
    {
        (_, _, FixedClock clock, AccessCountryCache cache) = Cached();
        var first = IPAddress.Parse("10.0.0.1");
        cache.Set(first, "IT");
        clock.Current = Now.AddMinutes(1);
        cache.Set(first, "FR");

        clock.Current = Now.AddMinutes(10).AddSeconds(30);
        cache.Set(IPAddress.Parse("10.0.0.2"), "DE");

        Assert.True(cache.TryGet(first, out string? country));
        Assert.Equal("FR", country);
    }

    [Fact]
    public async Task ConcurrentRequestsKeepTheBoundAndTheAnswers()
    {
        (CachedCountryResolver resolver, _, _, AccessCountryCache cache) =
            Cached(capacity: 50);

        await Parallel.ForEachAsync(
            Enumerable.Range(0, 2000),
            new ParallelOptions { MaxDegreeOfParallelism = 16 },
            async (index, token) =>
            {
                string? country = await Ask(
                    resolver,
                    $"10.1.{index / 250}.{index % 250}",
                    token
                );
                Assert.Equal("IT", country);
            }
        );

        Assert.True(cache.Count <= 50);
    }

    [Fact]
    public async Task ConcurrentRequestsForOneAddressAllGetItsCountry()
    {
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            _,
            AccessCountryCache cache
        ) = Cached();

        string?[] answers = await Task.WhenAll(
            Enumerable
                .Range(0, 64)
                .Select(_ => Task.Run(async () => await Ask(resolver, Office)))
        );

        Assert.All(answers, answer => Assert.Equal("IT", answer));
        Assert.Equal(1, cache.Count);
        Assert.InRange(inner.Calls, 1, 64);
    }

    [Fact]
    public async Task HostAndTenantListsShareOneCachedLookup()
    {
        (CachedCountryResolver resolver, FakeResolver inner, _, _) = Cached();
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            null,
            Countries(["FR"])
        );
        var tenant = AccessTenantSnapshot.Create(
            "t1",
            new AccessTenantPolicy([], [], Countries(["DE"])),
            snapshot
        );
        AccessPolicyEvaluator evaluator = new(
            snapshot,
            new FakeTenants(new() { ["t1"] = tenant }),
            resolver,
            new FixedClock(Now)
        );

        for (int index = 0; index < 3; index++)
        {
            AccessDecision decision = await evaluator.EvaluateAsync(
                Request(AccessPoint.TenantEntry, Office) with
                {
                    TenantId = "t1",
                },
                default
            );
            Assert.Equal(AccessOutcome.Allow, decision.Outcome);
        }

        Assert.Equal(1, inner.Calls);
    }

    [Fact]
    public async Task WithoutTheCacheEveryEvaluationAsksTheResolver()
    {
        FakeResolver resolver = new(_ => ValueTask.FromResult<string?>("IT"));
        AccessPolicyEvaluator evaluator = new(
            Snapshot(null, null, null, Countries(["FR"])),
            resolver: resolver
        );

        _ = await evaluator.EvaluateAsync(
            Request(AccessPoint.Login, Office),
            default
        );
        _ = await evaluator.EvaluateAsync(
            Request(AccessPoint.Login, Office),
            default
        );

        Assert.Equal(2, resolver.Calls);
    }

    [Theory]
    [InlineData(AccessPoint.Login)]
    [InlineData(AccessPoint.Refresh)]
    [InlineData(AccessPoint.Anonymous)]
    [InlineData(AccessPoint.StepUp)]
    [InlineData(AccessPoint.TenantEntry)]
    public async Task AFailedResolutionIsUnavailableUnderAnAllowListAtEveryPointAndNeverCached(
        AccessPoint point
    )
    {
        bool failing = true;
        (
            CachedCountryResolver resolver,
            FakeResolver inner,
            _,
            AccessCountryCache cache
        ) = Cached(_ =>
            failing
                ? throw new InvalidOperationException("down")
                : ValueTask.FromResult<string?>("IT")
        );
        AccessPolicyEvaluator evaluator = new(
            Snapshot(null, null, null, Countries(null, ["IT"])),
            resolver: resolver
        );
        AccessRequest request = Request(
            point,
            Office,
            subject: point != AccessPoint.Anonymous
        );

        AccessDecision down = await evaluator.EvaluateAsync(request, default);
        Assert.True(down.Unavailable);
        Assert.Equal("unresolved", down.Country);
        Assert.Equal(0, cache.Count);

        failing = false;
        AccessDecision up = await evaluator.EvaluateAsync(request, default);
        Assert.Equal(AccessOutcome.Allow, up.Outcome);
        Assert.Equal(2, inner.Calls);
    }

    [Theory]
    [InlineData(AccessPoint.Login)]
    [InlineData(AccessPoint.Refresh)]
    [InlineData(AccessPoint.Anonymous)]
    [InlineData(AccessPoint.StepUp)]
    [InlineData(AccessPoint.TenantEntry)]
    public async Task AFailedResolutionLetsADenyListThroughAtEveryPoint(
        AccessPoint point
    )
    {
        (CachedCountryResolver resolver, _, _, _) = Cached(_ =>
            throw new InvalidOperationException("down")
        );
        AccessPolicyEvaluator evaluator = new(
            Snapshot(null, null, null, Countries(["IT"])),
            resolver: resolver
        );

        AccessDecision decision = await evaluator.EvaluateAsync(
            Request(point, Office, subject: point != AccessPoint.Anonymous),
            default
        );

        Assert.Equal(AccessOutcome.Allow, decision.Outcome);
        Assert.False(decision.Unavailable);
    }

    // --- the registered wiring ---------------------------------------------

    [Fact]
    public async Task TheRegisteredGateResolvesAnAddressOnceAcrossRequestsUntilTheCacheExpires()
    {
        await using var host = new AccessGateHost();
        host.Resolver.Country = "IT";
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions(["RU"], [])
            )
        );

        await host.ProbeAsync("203.0.113.9");
        await host.ProbeAsync("203.0.113.9");
        await host.ProbeAsync("203.0.113.77");
        Assert.Equal(2, host.Resolver.Calls);

        host.Clock.Advance(TimeSpan.FromMinutes(11));
        host.Services.GetRequiredService<AccessPolicySnapshot>()
            .ReplaceRuntimeBlocks([], host.Clock.GetUtcNow());
        await host.ProbeAsync("203.0.113.9");
        Assert.Equal(3, host.Resolver.Calls);
    }

    [Fact]
    public async Task TheRegisteredGateKeepsAskingAfterAFailedResolution()
    {
        int calls = 0;
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options =>
                options.Countries = new CountryConditions([], ["IT"])
            ),
            services =>
                services.AddSingleton<ICountryResolver>(
                    new FakeResolver(_ =>
                        ++calls == 1
                            ? throw new InvalidOperationException("down")
                            : ValueTask.FromResult<string?>("IT")
                    )
                )
        );

        Assert.Equal(
            "Unavailable",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task WithoutAResolverAndWithoutListsNothingChanges()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(AccessGateHost.Socket(), services =>
            services.RemoveAll<ICountryResolver>()
        );

        Assert.Equal(
            "Allow",
            (await host.ProbeAsync("203.0.113.9")).Text("anonymous")
        );
    }

    private static (
        CachedCountryResolver Resolver,
        FakeResolver Inner,
        FixedClock Clock,
        AccessCountryCache Cache
    ) Cached(
        Func<IPAddress, ValueTask<string?>>? resolve = null,
        int capacity = AccessCountryCache.DefaultCapacity
    )
    {
        FixedClock clock = new(Now);
        AccessCountryCache cache = new(clock, capacity);
        FakeResolver inner = new(
            resolve ?? (_ => ValueTask.FromResult<string?>("IT"))
        );
        return (new CachedCountryResolver(inner, cache), inner, clock, cache);
    }

    private static ValueTask<string?> Ask(
        CachedCountryResolver resolver,
        string address,
        CancellationToken token = default
    ) => resolver.ResolveAsync(IPAddress.Parse(address), token);
}
