using System.Collections.Concurrent;
using System.Text.Json;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Services;
using Tasselli.Caching.FusionCache;
using ZiggyCreatures.Caching.Fusion;
using ZiggyCreatures.Caching.Fusion.Backplane;
using ZiggyCreatures.Caching.Fusion.Serialization;

namespace Tasselli.Integrations.Tests;

public sealed class CacheSharingTests
{
    private static readonly TimeSpan Minute = TimeSpan.FromMinutes(1);

    [Fact]
    public async Task A_value_the_rule_does_not_name_never_leaves_the_process()
    {
        await using var nodes = new Nodes();

        await nodes.A.SetAsync("set", new Person("secret"), Minute);
        await nodes.A.GetOrSetAsync(
            "filled",
            _ => Task.FromResult(new Person("secret")),
            Minute
        );
        await nodes.A.GetOrDefaultAsync<Person>("read");

        Assert.Empty(nodes.Store.Touched);
        Assert.Equal(
            "secret",
            (await nodes.A.GetOrDefaultAsync<Person>("set"))!.Name
        );
    }

    [Fact]
    public async Task A_value_left_in_the_distributed_cache_is_not_read_back()
    {
        await using var nodes = new Nodes();
        await nodes.Open.SetAsync("person", new Person("old"), Minute);
        Assert.NotEmpty(nodes.Store.Keys);

        Assert.Null(await nodes.A.GetOrDefaultAsync<Person>("person"));
        Person? filled = await nodes.A.GetOrSetAsync(
            "person",
            _ => Task.FromResult(new Person("new")),
            Minute
        );

        Assert.Equal("new", filled!.Name);
    }

    [Fact]
    public async Task A_set_does_not_bring_back_what_the_distributed_cache_still_had()
    {
        await using var nodes = new Nodes();
        await nodes.Open.SetAsync(
            "person",
            new Person("old"),
            TimeSpan.FromHours(1)
        );
        await FillAsync(nodes.B, "b");
        int touched = nodes.Store.Touched.Count;

        await nodes.A.SetAsync("person", new Person("changed"), Minute);

        Assert.Null(await nodes.B.GetOrDefaultAsync<Person>("person"));
        Assert.Equal(
            "changed",
            (await nodes.A.GetOrDefaultAsync<Person>("person"))!.Name
        );
        Assert.Equal(touched, nodes.Store.Touched.Count);
        Assert.Empty(nodes.Store.Keys);
    }

    [Fact]
    public async Task A_shared_value_reaches_the_other_instance()
    {
        await using var nodes = new Nodes();

        await nodes.A.SetAsync("menu", new Menu("pizza"), Minute);

        Assert.Equal(
            "pizza",
            (await nodes.B.GetOrDefaultAsync<Menu>("menu"))!.Dish
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_change_drops_the_copy_of_the_others_and_a_load_does_not(
        bool removed
    )
    {
        await using var nodes = new Nodes();
        await FillAsync(nodes.B, "b");
        await FillAsync(nodes.A, "a");
        Assert.Equal(
            "b",
            (await nodes.B.GetOrDefaultAsync<Person>("person"))!.Name
        );

        if (removed)
        {
            await nodes.A.RemoveAsync("person");
        }
        else
        {
            await nodes.A.SetAsync("person", new Person("changed"), Minute);
        }

        Assert.Null(await nodes.B.GetOrDefaultAsync<Person>("person"));
        Assert.Equal(
            removed ? null : "changed",
            (await nodes.A.GetOrDefaultAsync<Person>("person"))?.Name
        );
    }

    [Fact]
    public async Task A_remove_ends_after_the_distributed_delete()
    {
        await using var nodes = new Nodes();
        await nodes.Open.SetAsync("menu", new Menu("pizza"), Minute);
        var gate = new TaskCompletionSource();
        nodes.Store.BeforeRemove = gate.Task;

        Task removing = nodes.Open.RemoveAsync("menu");
        await nodes.Store.Removing.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.False(removing.IsCompleted);
        gate.SetResult();
        await removing.WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Empty(nodes.Store.Keys);
    }

    [Fact]
    public async Task Clearing_the_cache_of_the_host_clears_every_instance()
    {
        await using var nodes = new Nodes();
        await nodes.A.SetAsync("menu", new Menu("pizza"), Minute);
        await FillAsync(nodes.B, "b");

        await nodes.FusionA.ClearAsync(allowFailSafe: false);

        Assert.Null(await nodes.B.GetOrDefaultAsync<Person>("person"));
        Assert.Null(await nodes.B.GetOrDefaultAsync<Menu>("menu"));
    }

    [Fact]
    public void A_rule_that_would_not_apply_is_refused()
    {
        var own = new ServiceCollection();
        own.AddSingleton<ICacheService>(_ => null!);
        Assert.Throws<InvalidOperationException>(() =>
            own.AddTasselliCache((_, _) => false)
        );

        var twice = new ServiceCollection();
        twice.AddTasselliCache();
        twice.AddTasselliCache((_, _) => false);
        Assert.Throws<InvalidOperationException>(() =>
            twice.AddTasselliCache((_, _) => true)
        );
    }

    private static Task<Person?> FillAsync(ICacheService cache, string name) =>
        cache.GetOrSetAsync(
            "person",
            _ => Task.FromResult(new Person(name)),
            Minute
        );

    internal sealed record Person(string Name);

    internal sealed record Menu(string Dish);

    // Two instances with the rule and one without, over one distributed cache.
    private sealed class Nodes : IAsyncDisposable
    {
        private readonly List<ServiceProvider> _providers = [];
        private readonly Hub _hub = new();

        public Store Store { get; } = new();

        public ICacheService A { get; }

        public ICacheService B { get; }

        public ICacheService Open { get; }

        public IFusionCache FusionA =>
            _providers[0].GetRequiredService<IFusionCache>();

        public Nodes()
        {
            A = Start(true);
            B = Start(true);
            Open = Start(false);
        }

        public async ValueTask DisposeAsync()
        {
            foreach (ServiceProvider provider in _providers)
            {
                await provider.DisposeAsync();
            }
        }

        private ICacheService Start(bool rule)
        {
            var services = new ServiceCollection();
            services
                .AddFusionCache()
                .WithOptions(options =>
                    options.WaitForInitialBackplaneSubscribe = true
                )
                // As a host that wants short calls sets it.
                .WithDefaultEntryOptions(options =>
                {
                    options.AllowBackgroundDistributedCacheOperations = true;
                    options.AllowBackgroundBackplaneOperations = false;
                })
                .WithDistributedCache(Store, new Json())
                .WithBackplane(new Backplane(_hub));
            if (rule)
            {
                // Registered first by a package, then with the rule.
                services.AddTasselliCache();
                services.AddTasselliCache((_, type) => type == typeof(Menu));
            }
            else
            {
                services.AddTasselliCache();
            }
            ServiceProvider provider = services.BuildServiceProvider();
            _providers.Add(provider);
            return provider.GetRequiredService<ICacheService>();
        }
    }

    private sealed class Store : IDistributedCache
    {
        private readonly ConcurrentDictionary<string, byte[]> _values = new();
        private readonly ConcurrentQueue<string> _touched = new();
        private readonly TaskCompletionSource _removing = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );

        // FusionCache keeps entries of its own under this name.
        public IReadOnlyList<string> Keys =>
            [.. _values.Keys.Where(IsOfTheHost)];

        public IReadOnlyList<string> Touched =>
            [.. _touched.Where(IsOfTheHost)];

        public Task BeforeRemove { get; set; } = Task.CompletedTask;

        public Task Removing => _removing.Task;

        public byte[]? Get(string key)
        {
            _touched.Enqueue(key);
            return _values.GetValueOrDefault(key);
        }

        public Task<byte[]?> GetAsync(
            string key,
            CancellationToken token = default
        ) => Task.FromResult(Get(key));

        public void Set(
            string key,
            byte[] value,
            DistributedCacheEntryOptions options
        )
        {
            _touched.Enqueue(key);
            _values[key] = value;
        }

        public Task SetAsync(
            string key,
            byte[] value,
            DistributedCacheEntryOptions options,
            CancellationToken token = default
        )
        {
            Set(key, value, options);
            return Task.CompletedTask;
        }

        public void Refresh(string key) { }

        public Task RefreshAsync(
            string key,
            CancellationToken token = default
        ) => Task.CompletedTask;

        public void Remove(string key) => _values.TryRemove(key, out _);

        public async Task RemoveAsync(
            string key,
            CancellationToken token = default
        )
        {
            _removing.TrySetResult();
            await BeforeRemove;
            Remove(key);
        }

        private static bool IsOfTheHost(string key) =>
            !key.Contains("__fc:", StringComparison.Ordinal);
    }

    private sealed class Hub
    {
        public ConcurrentDictionary<
            Backplane,
            BackplaneSubscriptionOptions
        > Listeners { get; } = new();
    }

    private sealed class Backplane(Hub hub) : IFusionCacheBackplane
    {
        public void Subscribe(BackplaneSubscriptionOptions options) =>
            hub.Listeners[this] = options;

        public ValueTask SubscribeAsync(BackplaneSubscriptionOptions options)
        {
            Subscribe(options);
            return ValueTask.CompletedTask;
        }

        public void Unsubscribe() => hub.Listeners.TryRemove(this, out _);

        public ValueTask UnsubscribeAsync()
        {
            Unsubscribe();
            return ValueTask.CompletedTask;
        }

        public void Publish(
            BackplaneMessage message,
            FusionCacheEntryOptions options,
            CancellationToken token = default
        ) => PublishAsync(message, options, token).AsTask().Wait(token);

        public async ValueTask PublishAsync(
            BackplaneMessage message,
            FusionCacheEntryOptions options,
            CancellationToken token = default
        )
        {
            foreach (
                (
                    Backplane listener,
                    BackplaneSubscriptionOptions subscription
                ) in hub.Listeners
            )
            {
                if (
                    listener != this
                    && subscription.IncomingMessageHandlerAsync is { } handler
                )
                {
                    await handler(message);
                }
            }
        }
    }

    private sealed class Json : IFusionCacheSerializer
    {
        public byte[] Serialize<T>(T? obj) =>
            JsonSerializer.SerializeToUtf8Bytes(obj);

        public T? Deserialize<T>(byte[] data) =>
            JsonSerializer.Deserialize<T>(data);

        public ValueTask<byte[]> SerializeAsync<T>(
            T? obj,
            CancellationToken token = default
        ) => ValueTask.FromResult(Serialize(obj));

        public ValueTask<T?> DeserializeAsync<T>(
            byte[] data,
            CancellationToken token = default
        ) => ValueTask.FromResult(Deserialize<T>(data));
    }
}
