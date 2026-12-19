#pragma warning disable CA2000 // The using declaration owns the harness; the analyzer cannot follow the fluent chain that builds it.
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Search;
using static Tasselli.Search.Tests.SearchHarness;

namespace Tasselli.Search.Tests;

// Options that follow a reload: a snapshot that keeps its last valid value.
[Collection("Search meters")]
public sealed class SearchOptionsReloadTests
{
    [Fact]
    public async Task AReloadOfWeightsTimeoutsDeadlineAndTheLimitApplyFromTheNextRequest()
    {
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build(
            new()
            {
                ["Search:Weights:orders"] = "1",
                ["Search:MaximumResults"] = "5",
            }
        );
        await using (h)
        {
            h.Provider<TagA>(Descriptor("orders", "orders.read", "order"))
                .Provider<TagB>(
                    Descriptor("customers", "customers.read", "customer")
                );
            await h.StartAsync();
            h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));
            h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "2", 0.6));
            Assert.Equal(
                ["2", "1"],
                (await h.SearchAsync("example", 5)).Results.Select(r => r.Id)
            );

            Reload(source, "Search:Weights:orders", "2");
            root.Reload();

            Assert.Equal(
                ["1", "2"],
                (await h.SearchAsync("example", 5)).Results.Select(r => r.Id)
            );

            // The limit is the live MaximumResults.
            await Assert.ThrowsAsync<SearchException>(() =>
                h.SearchAsync("example", 6)
            );
            Reload(source, "Search:MaximumResults", "10");
            root.Reload();
            Assert.Equal(
                2,
                (await h.SearchAsync("example", 10)).Results.Length
            );
        }
    }

    [Fact]
    public async Task AReloadLoweringTheDeadlineCapsTheProviderTimeoutOfADescriptor()
    {
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build(new() { ["Search:Deadline"] = "00:00:05" });
        await using (h)
        {
            h.Provider<TagA>(
                new("slow", ["orders.read"], ["order"])
                {
                    Timeout = TimeSpan.FromSeconds(4),
                }
            );
            await h.StartAsync();
            h.Scripts.Of<TagA>().Run = async (_, token) =>
            {
                await Task.Delay(Timeout.Infinite, token);
                return [];
            };
            Reload(source, "Search:Deadline", "00:00:00.300");
            root.Reload();

            DateTimeOffset begin = DateTimeOffset.UtcNow;
            SearchAnswer answer = await h.SearchAsync("example");

            Assert.Equal(["slow"], answer.Incomplete.AsEnumerable());
            Assert.True(
                DateTimeOffset.UtcNow - begin < TimeSpan.FromSeconds(3)
            );
        }
    }

    [Fact]
    public async Task AnInvalidReloadKeepsTheLastValidSnapshotAndCountsOnceNotPerRequest()
    {
        using MeterSink meters = new();
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build(new() { ["Search:Weights:orders"] = "2" });
        await using (h)
        {
            h.Provider<TagA>(Descriptor("orders", "orders.read", "order"))
                .Provider<TagB>(
                    Descriptor("customers", "customers.read", "customer")
                );
            await h.StartAsync();
            h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));
            h.Scripts.Of<TagB>().Run = Returns(Hit("customer", "2", 0.6));

            Reload(source, "Search:MaximumResults", "9999");
            root.Reload();
            for (int request = 0; request < 3; request++)
            {
                Assert.Equal(
                    ["1", "2"],
                    (await h.SearchAsync("example", 5)).Results.Select(r =>
                        r.Id
                    )
                );
            }

            Assert.Equal(1, meters.Count("tasselli.search.options.rejected"));
            Assert.Single(h.Logs.Entries, entry =>
                entry.Message.Contains("rejected", StringComparison.Ordinal)
            );
            Assert.Contains(
                "MaximumResults",
                h.Logs.All,
                StringComparison.Ordinal
            );

            // A value that does not even bind is rejected too.
            Reload(source, "Search:Deadline", "not a time");
            root.Reload();
            Assert.Equal(2, meters.Count("tasselli.search.options.rejected"));
            Assert.Equal(2, (await h.SearchAsync("example", 5)).Results.Length);
        }
    }

    [Fact]
    public async Task AnUnknownProviderKeyIsIgnoredAfterStartAndWarnedAbout()
    {
        using MeterSink meters = new();
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build([]);
        await using (h)
        {
            h.Provider<TagA>(Descriptor("orders", "orders.read", "order"));
            await h.StartAsync();
            h.Scripts.Of<TagA>().Run = Returns(Hit("order", "1", 0.5));

            Reload(source, "Search:Weights:gone-connector", "3");
            root.Reload();
            SearchAnswer answer = await h.SearchAsync("example");

            Assert.Equal(0.5, Assert.Single(answer.Results).Score);
            // A dropped key is a warning, not a rejection.
            Assert.Equal(0, meters.Count("tasselli.search.options.rejected"));
            Assert.Contains(
                "gone-connector",
                h.Logs.All,
                StringComparison.Ordinal
            );
        }
    }

    [Fact]
    public async Task ABulkheadOrBreakerChangeIsAcceptedWithARestartWarningAndKeepsTheStartSizes()
    {
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build(
            new()
            {
                ["Search:MaximumConcurrentCalls"] = "1",
                ["Search:MaximumAbandonedCalls"] = "1",
            }
        );
        await using (h)
        {
            h.Provider<TagA>(Descriptor("orders", "orders.read", "order"));
            await h.StartAsync();
            TaskCompletionSource entered = new(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            TaskCompletionSource release = new(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            h.Scripts.Of<TagA>().Run = async (_, token) =>
            {
                entered.TrySetResult();
                await release.Task.WaitAsync(token);
                return [];
            };

            Reload(source, "Search:MaximumConcurrentCalls", "8");
            root.Reload();

            Assert.Contains(
                "MaximumConcurrentCalls",
                h.Logs.All,
                StringComparison.Ordinal
            );
            Assert.Contains(
                "restart",
                h.Logs.All,
                StringComparison.OrdinalIgnoreCase
            );
            // The providers first called after it still use the start size: a
            // second parallel call is skipped.
            Task<SearchAnswer> first = h.SearchAsync("example");
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(10));
            SearchAnswer second = await h.SearchAsync("example");
            Assert.Equal(["orders"], second.Incomplete.AsEnumerable());
            release.SetResult();
            await first;
        }
    }

    [Fact]
    public async Task OneSnapshotServesOneRequestAcrossAReload()
    {
        (
            SearchHarness h,
            MemoryConfigurationProvider source,
            ConfigurationRoot root
        ) = Build(new() { ["Search:MaximumResults"] = "5" });
        await using (h)
        {
            h.Provider<TagA>(Descriptor("orders", "orders.read", "order"));
            await h.StartAsync();
            ISearchOptionsSnapshot snapshot =
                h.Services.GetRequiredService<ISearchOptionsSnapshot>();
            SearchOptions held = snapshot.Current;

            Reload(source, "Search:MaximumResults", "7");
            root.Reload();

            // The value a request read stays whole; the next read is new.
            Assert.Equal(5, held.MaximumResults);
            Assert.Equal(7, snapshot.Current.MaximumResults);
            await using AsyncServiceScope scope = h.Services.CreateAsyncScope();
            await scope
                .ServiceProvider.GetRequiredService<ISearchWithOptions>()
                .SearchAsync(
                    held,
                    TimeProvider.System.GetTimestamp(),
                    Caller(),
                    Scope(),
                    "example",
                    5,
                    default
                );
            await Assert.ThrowsAsync<SearchException>(() =>
                scope
                    .ServiceProvider.GetRequiredService<ISearchWithOptions>()
                    .SearchAsync(
                        held,
                        TimeProvider.System.GetTimestamp(),
                        Caller(),
                        Scope(),
                        "example",
                        6,
                        default
                    )
            );
        }
    }

    private static (
        SearchHarness Harness,
        MemoryConfigurationProvider Source,
        ConfigurationRoot Root
    ) Build(
        Dictionary<string, string?> values,
        Action<IServiceCollection>? services = null
    )
    {
        MemoryConfigurationSource source = new() { InitialData = values };
        MemoryConfigurationProvider provider = new(source);
        var root = new ConfigurationRoot([provider]);
        var harness = new SearchHarness(services: collection =>
        {
            collection.Configure<SearchOptions>(root.GetSection("Search"));
            services?.Invoke(collection);
        });
        provider.Load();
        return (harness, provider, root);
    }

    private static void Reload(
        MemoryConfigurationProvider source,
        string key,
        string? value
    )
    {
        source.Set(key, value);
        // Setting a value raises the reload token of the root.
        source.Load();
    }
}
