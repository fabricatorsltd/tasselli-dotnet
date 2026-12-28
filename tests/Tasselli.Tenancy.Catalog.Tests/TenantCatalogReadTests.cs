using System.Collections.Concurrent;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Scoping;
using Tasselli.Tenancy;
using Tasselli.Tenancy.Catalog;

namespace Tasselli.Integrations.Tests;

// When the catalog is read and what an answer is worth, over a source whose
// reads a test ends in the order it needs.
public sealed class TenantCatalogReadTests : IDisposable
{
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    private readonly WaitClock _clock = new();
    private readonly Source _source = new();
    private TenantCatalog? _catalog;

    [Fact]
    public async Task A_known_tenant_is_answered_without_a_read()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);

        ValueTask<TenantCatalogEntry?> found = catalog.FindAsync(
            "a",
            CancellationToken.None
        );

        Assert.True(found.IsCompletedSuccessfully);
        Assert.Equal((short)1, (await found)!.Database.Index);
        Assert.Null(await FindAsync("A"));
        Assert.Equal(2, _source.Reads);
    }

    [Fact]
    public async Task A_missing_tenant_causes_one_read_a_second()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);

        // A read that started after the question knows that it is unknown.
        Assert.Null(await FindAsync("b"));
        Assert.Equal(2, _source.Reads);

        // The limit turns into no answer: both wait for the next read.
        _source.List("a", "b");
        Task<TenantCatalogEntry?> added = FindAsync("b");
        Task<TenantCatalogEntry?> unknown = FindAsync("c");
        await _clock.WaitedAsync(Guard);
        _clock.Advance(TimeSpan.FromSeconds(1) - TimeSpan.FromTicks(1));
        Assert.Equal(2, _source.Reads);
        Assert.False(added.IsCompleted);

        _clock.Advance(TimeSpan.FromTicks(1));
        Assert.Equal((short)2, (await added.WaitAsync(Guard))!.Database.Index);
        Assert.Null(await unknown.WaitAsync(Guard));
        Assert.Equal(3, _source.Reads);
    }

    [Fact]
    public async Task Two_first_requests_of_one_tenant_share_a_read()
    {
        _ = Catalog();
        TaskCompletionSource hold = _source.Hold();
        _source.List("a");

        Task<TenantCatalogEntry?> first = FindAsync("a");
        Task<TenantCatalogEntry?> second = FindAsync("a");
        await _source.StartedAsync(1);
        hold.SetResult();

        Assert.Same(
            (await first.WaitAsync(Guard))!.Handle,
            (await second.WaitAsync(Guard))!.Handle
        );
        Assert.Equal(1, _source.Reads);
    }

    [Fact]
    public async Task A_read_that_started_before_the_question_does_not_answer_unknown()
    {
        _ = Catalog();
        TaskCompletionSource hold = _source.Hold();
        Task<TenantCatalogEntry?> first = FindAsync("x");
        await _source.StartedAsync(1);

        // Activated after the running read listed the tenants.
        _source.List("a");
        Task<TenantCatalogEntry?> second = FindAsync("a");
        hold.SetResult();

        Assert.Null(await first.WaitAsync(Guard));
        await _clock.WaitedAsync(Guard);
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.NotNull(await second.WaitAsync(Guard));
    }

    [Fact]
    public async Task A_read_that_ends_after_a_newer_one_changes_nothing()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        TaskCompletionSource hold = _source.Hold();
        Task<TenantCatalogRead> older = catalog.ReadAsync(
            CancellationToken.None
        );
        await _source.StartedAsync(1);
        _source.List([("a", TenantState.Suspended), ("b", TenantState.Active)]);
        await catalog.ReadAsync(CancellationToken.None);
        TenantCatalogSnapshot newer = catalog.Last!;

        hold.SetResult();
        TenantCatalogRead late = await older.WaitAsync(Guard);

        Assert.Single(late.Rows);
        Assert.Same(newer, catalog.Last);
        Assert.False(catalog.Last!.Of("a")!.IsActive);
    }

    [Fact]
    public async Task An_outage_is_never_an_unknown_tenant()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);
        _source.Failure = new IOException("Host=db;Password=secret");

        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.NotNull(await FindAsync("a"));
        TenantUnavailableException error =
            await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                FindAsync("b")
            );
        Assert.DoesNotContain(
            "secret",
            error.ToString(),
            StringComparison.Ordinal
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            catalog.ReadAsync(CancellationToken.None)
        );

        // One tick later the last list is too old for every tenant.
        _clock.Advance(TimeSpan.FromTicks(1));
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            FindAsync("a")
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            catalog.SnapshotAsync(CancellationToken.None).AsTask()
        );

        _source.Failure = null;
        _clock.Advance(TimeSpan.FromSeconds(1));
        Assert.NotNull(await FindAsync("a"));
    }

    [Fact]
    public async Task A_clock_that_is_set_back_does_not_keep_an_old_list()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);
        _source.List([("a", TenantState.Suspended)]);

        _clock.Advance(TimeSpan.FromHours(-1));

        Assert.False((await FindAsync("a"))!.IsActive);
    }

    [Fact]
    public async Task A_caller_that_gives_up_does_not_end_the_read_of_the_others()
    {
        _ = Catalog();
        TaskCompletionSource hold = _source.Hold();
        _source.List("a");
        using var impatient = new CancellationTokenSource();
        Task<TenantCatalogEntry?> first = FindAsync("a", impatient.Token);
        await _source.StartedAsync(1);
        Task<TenantCatalogEntry?> second = FindAsync("a");

        await impatient.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            first.WaitAsync(Guard)
        );
        hold.SetResult();

        Assert.NotNull(await second.WaitAsync(Guard));
    }

    [Fact]
    public async Task A_shared_read_does_not_run_in_the_tenant_that_started_it()
    {
        _ = Catalog();
        _source.List("a");

        await TenantFrame.RunAsync(
            "somebody",
            token => FindAsync("a", token),
            CancellationToken.None
        );

        Assert.Equal([null], _source.Tenants);
    }

    [Fact]
    public async Task A_catalog_that_hangs_holds_nobody_longer_than_the_limit()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);
        catalog.ReadLimit = TimeSpan.FromMilliseconds(50);
        _source.Hangs = true;

        // Known tenants do not notice.
        Assert.NotNull(await FindAsync("a").WaitAsync(Guard));
        // Four reads are left behind, and no fifth one takes a thread.
        for (int round = 0; round < 6; round++)
        {
            await Assert.ThrowsAsync<TenantUnavailableException>(() =>
                catalog.ReadAsync(CancellationToken.None).WaitAsync(Guard)
            );
        }
        await _source.StartedAsync(5);
        Assert.Equal(5, _source.Reads);

        _source.EndHanging();
        while (true)
        {
            try
            {
                await catalog.ReadAsync(CancellationToken.None);
                break;
            }
            catch (TenantUnavailableException)
            {
                await Task.Delay(10);
            }
        }
    }

    [Fact]
    public async Task Disposal_ends_the_read_that_runs()
    {
        TenantCatalog catalog = Catalog();
        _source.Hangs = true;
        Task<TenantCatalogEntry?> waiting = FindAsync("a");
        await _source.StartedAsync(1);

        catalog.Dispose();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            waiting.WaitAsync(Guard)
        );
        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            FindAsync("a").WaitAsync(Guard)
        );
        _source.EndHanging();
    }

    [Fact]
    public async Task Disposal_ends_the_wait_for_the_next_read()
    {
        TenantCatalog catalog = Catalog();
        Assert.Null(await FindAsync("a"));
        Task<TenantCatalogEntry?> waiting = FindAsync("a");
        await _clock.WaitedAsync(Guard);

        catalog.Dispose();

        await Assert.ThrowsAsync<TenantUnavailableException>(() =>
            waiting.WaitAsync(Guard)
        );
        Assert.Equal(1, _source.Reads);
    }

    [Fact]
    public async Task What_was_checked_of_a_database_outlives_a_read()
    {
        TenantCatalog catalog = Catalog();
        _source.List("a", "b");
        await catalog.ReadAsync(CancellationToken.None);
        TenantDatabaseHandle first = catalog.Last!.Of("a")!.Handle;

        _source.List("a");
        await catalog.ReadAsync(CancellationToken.None);

        Assert.Same(first, catalog.Last!.Of("a")!.Handle);
        Assert.Null(catalog.Last!.Of("b"));
        Assert.Null(catalog.Last!.Of(2));
    }

    public void Dispose()
    {
        _catalog?.Dispose();
        _source.Dispose();
        _clock.Dispose();
    }

    private TenantCatalog Catalog() =>
        _catalog = new(
            _source,
            new(
                0,
                TimeSpan.FromSeconds(30),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromMinutes(5)
            ),
            _clock,
            NullLogger<TenantCatalog>.Instance
        )
        {
            ReadLimit = TimeSpan.FromMinutes(1),
        };

    private Task<TenantCatalogEntry?> FindAsync(
        string tenantId,
        CancellationToken cancellationToken = default
    ) => _catalog!.FindAsync(tenantId, cancellationToken).AsTask();

    // Lists the tenants as they are when a read starts.
    private sealed class Source : ITenantCatalogSource, IDisposable
    {
        private readonly ConcurrentQueue<TaskCompletionSource> _holds = [];
        private readonly TaskCompletionSource _hanging = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private readonly SemaphoreSlim _starts = new(0);
        private (string TenantId, TenantState State)[] _tenants = [];
        private int _reads;

        public int Reads => Volatile.Read(ref _reads);

        /// <summary>The tenant each read ran in.</summary>
        public ConcurrentQueue<string?> Tenants { get; } = [];

        public Exception? Failure { get; set; }

        /// <summary>Whether a read goes on after its token was cancelled.</summary>
        public bool Hangs { get; set; }

        public void List(params string[] tenants) =>
            List([.. tenants.Select(tenant => (tenant, TenantState.Active))]);

        public void List((string TenantId, TenantState State)[] tenants) =>
            _tenants = tenants;

        /// <summary>The next read waits for this after it saw the tenants.</summary>
        public TaskCompletionSource Hold()
        {
            var hold = new TaskCompletionSource(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            _holds.Enqueue(hold);
            return hold;
        }

        public void Dispose() => _starts.Dispose();

        public void EndHanging()
        {
            Hangs = false;
            _hanging.TrySetResult();
        }

        /// <summary>Waits until so many more reads started.</summary>
        public async Task StartedAsync(int reads)
        {
            for (int read = 0; read < reads; read++)
            {
                Assert.True(await _starts.WaitAsync(Guard));
            }
        }

        bool ITenantCatalogSource.Reads(TenantDatabaseAccess access) => true;

        public async Task<IReadOnlyList<TenantCatalogRow>> ReadAsync(
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _reads);
            Tenants.Enqueue(TenantFrame.Current?.TenantId);
            (string TenantId, TenantState State)[] tenants = _tenants;
            _starts.Release();
            if (_holds.TryDequeue(out TaskCompletionSource? hold))
            {
                await hold.Task;
            }
            if (Hangs)
            {
                await _hanging.Task;
            }
            return Failure is { } failure
                ? throw failure
                :
                [
                    .. tenants.Select(
                        (tenant, position) =>
                            new TenantCatalogRow(
                                (short)(position + 1),
                                tenant.TenantId,
                                tenant.State,
                                Guid.Empty,
                                [
                                    TenantCredential.Missing,
                                    TenantCredential.Missing,
                                    TenantCredential.Missing,
                                ]
                            )
                    ),
                ];
        }
    }
}
