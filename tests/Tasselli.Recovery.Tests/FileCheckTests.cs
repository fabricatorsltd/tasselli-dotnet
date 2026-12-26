using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Recovery;

namespace Tasselli.Integrations.Tests;

public sealed class FileCheckTests
{
    private readonly TestClock _clock = new();
    private readonly Product _product = new();
    private readonly Bucket _bucket = new();

    [Theory]
    [InlineData(0)]
    [InlineData(499)]
    [InlineData(500)]
    [InlineData(501)]
    [InlineData(1001)]
    public async Task Both_directions_are_compared_in_batches(int count)
    {
        for (int i = 0; i < count; i++)
        {
            _product.Add($"kept-{i}");
            Store($"kept-{i}");
            _product.Add($"gone-{i}");
            Store($"left-{i}");
        }

        (FileCheckReport report, List<FileFinding> found) = await RunAsync();

        Assert.Equal(new(2 * count, 2 * count, count, count), report);
        Assert.Equal(
            Enumerable.Range(0, count).Select(i => $"gone-{i}").Order(),
            Keys(found, FileFindingKind.Missing)
        );
        Assert.Equal(
            Enumerable.Range(0, count).Select(i => $"left-{i}").Order(),
            Keys(found, FileFindingKind.Unused)
        );
        Assert.All(_product.Asked, size => Assert.InRange(size, 1, 500));
    }

    [Fact]
    public async Task The_streams_are_read_no_further_than_a_batch()
    {
        for (int i = 0; i < 1_200; i++)
        {
            _product.Add($"gone-{i}");
        }
        List<int> read = [];

        await CheckAsync(
            (_, _) =>
            {
                read.Add(_product.Listed);
                return ValueTask.CompletedTask;
            }
        );

        Assert.Equal(500, read[0]);
        Assert.Equal(1000, read[500]);
    }

    [Fact]
    public async Task A_key_that_two_rows_reference_is_reported_once()
    {
        _product.Add("gone");
        _product.Add("gone");

        (FileCheckReport report, List<FileFinding> found) = await RunAsync();

        Assert.Equal(new(2, 0, 1, 0), report);
        Assert.Single(found);
    }

    [Fact]
    public async Task A_young_file_is_not_unused()
    {
        var grace = TimeSpan.FromHours(24);
        Store("old", grace + TimeSpan.FromTicks(1));
        Store("limit", grace);
        Store("young", TimeSpan.Zero);
        Store("ahead", TimeSpan.FromHours(-1));

        (FileCheckReport report, List<FileFinding> found) = await RunAsync();

        Assert.Equal(new(0, 4, 0, 1), report);
        Assert.Equal(["old"], Keys(found, FileFindingKind.Unused));
    }

    [Fact]
    public async Task The_age_is_the_one_at_the_start_of_the_check()
    {
        Store("young", TimeSpan.FromHours(23));
        _bucket.Listing = () => _clock.Advance(TimeSpan.FromHours(2));

        (FileCheckReport report, _) = await RunAsync();

        Assert.Equal(0, report.Unused);
    }

    [Fact]
    public async Task A_row_deleted_during_the_check_is_not_missing()
    {
        _product.Add("deleted");
        _product.Add("gone");
        // The product deletes the row once the check has looked at the storage.
        _bucket.Looked = (key, _) =>
        {
            if (key == "deleted")
            {
                _product.Remove(key);
            }
        };

        (FileCheckReport report, List<FileFinding> found) = await RunAsync();

        Assert.Equal(["gone"], Keys(found, FileFindingKind.Missing));
        Assert.Equal(1, report.Missing);
    }

    [Fact]
    public async Task A_file_that_arrives_during_the_check_is_not_missing()
    {
        _product.Add("late");
        _bucket.Looked = (key, look) =>
        {
            if (look == 1)
            {
                Store(key, TimeSpan.Zero);
            }
        };

        (FileCheckReport report, List<FileFinding> found) = await RunAsync();

        Assert.Empty(found);
        Assert.Equal(0, report.Missing);
    }

    [Fact]
    public async Task A_file_deleted_during_the_check_is_not_unused()
    {
        Store("deleted");
        Store("left");
        _product.Answered = () => _bucket.Delete("deleted");

        (_, List<FileFinding> found) = await RunAsync();

        Assert.Equal(["left"], Keys(found, FileFindingKind.Unused));
    }

    [Fact]
    public async Task A_row_added_during_the_check_keeps_its_file()
    {
        Store("adopted");
        Store("left");
        _bucket.Looked = (key, _) =>
        {
            if (key == "adopted")
            {
                _product.Add(key);
            }
        };

        (_, List<FileFinding> found) = await RunAsync();

        Assert.Equal(["left"], Keys(found, FileFindingKind.Unused));
    }

    [Fact]
    public async Task The_storage_is_asked_for_a_few_keys_at_a_time()
    {
        for (int i = 0; i < 40; i++)
        {
            _product.Add($"kept-{i}");
            Store($"kept-{i}");
        }
        var full = new TaskCompletionSource();
        int running = 0;
        int most = 0;
        _bucket.Looking = async () =>
        {
            int now = Interlocked.Increment(ref running);
            InterlockedMax(ref most, now);
            if (now == 3)
            {
                full.TrySetResult();
            }
            // Held until three calls run together.
            await full.Task.WaitAsync(TimeSpan.FromSeconds(30));
            await Task.Yield();
            Interlocked.Decrement(ref running);
        };

        await RunAsync(options => options.Parallelism = 3);

        Assert.Equal(3, most);
    }

    [Fact]
    public async Task An_exception_of_the_callback_ends_the_check()
    {
        _product.Add("gone-1");
        _product.Add("gone-2");
        Store("left");
        int calls = 0;

        await Assert.ThrowsAsync<InvalidDataException>(() =>
            CheckAsync(
                (_, _) =>
                {
                    calls++;
                    throw new InvalidDataException();
                }
            )
        );

        Assert.Equal(1, calls);
        Assert.False(_bucket.Listed);
    }

    [Fact]
    public async Task The_callback_is_called_one_at_a_time()
    {
        for (int i = 0; i < 20; i++)
        {
            _product.Add($"gone-{i}");
            Store($"left-{i}");
        }
        int running = 0;
        int most = 0;

        FileCheckReport report = await CheckAsync(
            async (_, _) =>
            {
                InterlockedMax(ref most, Interlocked.Increment(ref running));
                await Task.Yield();
                Interlocked.Decrement(ref running);
            }
        );

        Assert.Equal(1, most);
        Assert.Equal(new(20, 20, 20, 20), report);
    }

    [Theory]
    [InlineData(FileFindingKind.Missing)]
    [InlineData(FileFindingKind.Unused)]
    public async Task A_cancellation_ends_the_check(FileFindingKind during)
    {
        // The fakes ignore the token, as an implementation can.
        for (int i = 0; i < 3; i++)
        {
            _product.Add($"gone-{i}");
            Store($"left-{i}");
        }
        using var cancellation = new CancellationTokenSource();
        var found = new List<FileFinding>();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CheckAsync(
                async (finding, _) =>
                {
                    found.Add(finding);
                    if (finding.Kind == during)
                    {
                        await cancellation.CancelAsync();
                    }
                },
                cancellationToken: cancellation.Token
            )
        );

        Assert.Single(found, finding => finding.Kind == during);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_cancellation_ends_the_reading(bool inventory)
    {
        for (int i = 0; i < 100; i++)
        {
            _product.Add($"kept-{i}");
            Store($"kept-{i}");
        }
        using var cancellation = new CancellationTokenSource();
        if (inventory)
        {
            _bucket.Listing = cancellation.Cancel;
        }
        else
        {
            _product.Listing = cancellation.Cancel;
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            CheckAsync(
                (_, _) => ValueTask.CompletedTask,
                cancellationToken: cancellation.Token
            )
        );

        Assert.Equal(inventory ? 1 : 0, _bucket.Read);
        Assert.Equal(inventory ? 100 : 1, _product.Listed);
    }

    [Theory]
    [InlineData(-1, 8)]
    [InlineData(0, 0)]
    public async Task Wrong_options_are_refused(int graceHours, int parallelism)
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        Register(builder.Services, options =>
        {
            options.GracePeriod = TimeSpan.FromHours(graceHours);
            options.Parallelism = parallelism;
        });
        using IHost host = builder.Build();

        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync()
        );
        using IServiceScope scope = host.Services.CreateScope();
        Assert.Throws<OptionsValidationException>(() =>
            scope.ServiceProvider.GetRequiredService<IFileCheck>()
        );
    }

    private static void InterlockedMax(ref int most, int value)
    {
        int seen;
        while (
            value > (seen = Volatile.Read(ref most))
            && Interlocked.CompareExchange(ref most, value, seen) != seen
        ) { }
    }

    private static IEnumerable<string> Keys(
        IEnumerable<FileFinding> found,
        FileFindingKind kind
    ) => found.Where(x => x.Kind == kind).Select(x => x.Key).Order();

    private void Register(
        IServiceCollection services,
        Action<FileCheckOptions>? configure = null
    )
    {
        services.AddSingleton<TimeProvider>(_clock);
        services.AddSingleton(_product);
        services.AddSingleton(_bucket);
        services.AddTasselliFileCheck<Product, Bucket>(configure);
    }

    private void Store(string key, TimeSpan? age = null) =>
        _bucket.Store(new(key, _clock.Now - (age ?? TimeSpan.FromDays(2))));

    private async Task<FileCheckReport> CheckAsync(
        Func<FileFinding, CancellationToken, ValueTask> onFound,
        Action<FileCheckOptions>? configure = null,
        CancellationToken cancellationToken = default
    )
    {
        var services = new ServiceCollection();
        Register(services, configure);
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IFileCheck>()
            .RunAsync(onFound, cancellationToken)
            .WaitAsync(TimeSpan.FromSeconds(60), CancellationToken.None);
    }

    private async Task<(FileCheckReport, List<FileFinding>)> RunAsync(
        Action<FileCheckOptions>? configure = null
    )
    {
        var found = new List<FileFinding>();
        FileCheckReport report = await CheckAsync(
            (finding, _) =>
            {
                found.Add(finding);
                return ValueTask.CompletedTask;
            },
            configure
        );
        return (report, found);
    }

    private sealed class Product : IFileReferences
    {
        private readonly List<string> _rows = [];

        public List<int> Asked { get; } = [];

        public int Listed { get; private set; }

        public Action? Listing { get; set; }

        public Action? Answered { get; set; }

        public void Add(string key) => _rows.Add(key);

        public void Remove(string key) => _rows.Remove(key);

        public async IAsyncEnumerable<string> ListAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            await Task.Yield();
            foreach (string key in _rows.ToArray())
            {
                Listed++;
                Listing?.Invoke();
                yield return key;
            }
        }

        public ValueTask<IReadOnlySet<string>> ReferencedAsync(
            IReadOnlyList<string> keys,
            CancellationToken cancellationToken
        )
        {
            Asked.Add(keys.Count);
            var found = new HashSet<string>(keys);
            found.IntersectWith(_rows);
            Answered?.Invoke();
            return new(found);
        }
    }

    private sealed class Bucket : IFileInventory
    {
        private readonly ConcurrentDictionary<string, StoredFile> _files =
            new();
        private readonly ConcurrentDictionary<string, int> _looks = new();

        public bool Listed { get; private set; }

        public int Read { get; private set; }

        public Action? Listing { get; set; }

        public Func<Task>? Looking { get; set; }

        // After a look, with its number for that key.
        public Action<string, int>? Looked { get; set; }

        public void Store(StoredFile file) => _files[file.Key] = file;

        public void Delete(string key) => _files.TryRemove(key, out _);

        public async IAsyncEnumerable<StoredFile> ListAsync(
            [EnumeratorCancellation] CancellationToken cancellationToken
        )
        {
            Listed = true;
            await Task.Yield();
            foreach (StoredFile file in _files.Values)
            {
                Read++;
                Listing?.Invoke();
                yield return file;
            }
        }

        public async ValueTask<bool> ExistsAsync(
            string key,
            CancellationToken cancellationToken
        )
        {
            if (Looking is not null)
            {
                await Looking();
            }
            bool exists = _files.ContainsKey(key);
            Looked?.Invoke(key, _looks.AddOrUpdate(key, 1, (_, n) => n + 1));
            return exists;
        }
    }
}
