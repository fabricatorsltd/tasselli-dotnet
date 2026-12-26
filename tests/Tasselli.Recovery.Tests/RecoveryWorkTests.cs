using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;
using Tasselli.Application.Recovery;

namespace Tasselli.Integrations.Tests;

// The pattern of the steps on a table of its own: how a store registers one,
// how it reaches the database and how it changes rows in pages.
public sealed class RecoveryWorkTests : IAsyncLifetime, IDisposable
{
    private const int Rows = 1_100;
    private readonly SqliteConnection _connection = new("Data Source=:memory:");
    private ServiceProvider _services = null!;

    public async Task InitializeAsync()
    {
        await _connection.OpenAsync();
        _services = new ServiceCollection()
            .AddDbContextFactory<LinksDb>(options =>
                options.UseSqlite(_connection)
            )
            .AddDbContextFactory<EmptyDb>(options =>
                options.UseSqlite(_connection)
            )
            .AddLinkStore<LinksDb>()
            .AddLinkStore<EmptyDb>()
            .BuildServiceProvider();
        await using LinksDb context = await OpenAsync();
        await context.Database.EnsureCreatedAsync();
        context.AddRange(
            Enumerable.Range(0, Rows).Select(_ => new LinkRecord())
        );
        await context.SaveChangesAsync();
    }

    public async Task DisposeAsync() => await _services.DisposeAsync();

    public void Dispose() => _connection.Dispose();

    [Theory]
    [InlineData(null, "", 600)]
    [InlineData(10, "", 600)]
    [InlineData(3600, "", 3600)]
    [InlineData(0, "", 0)]
    [InlineData(null, ";Default Timeout=3600", 3600)]
    [InlineData(null, ";Default Timeout=0", 0)]
    [InlineData(null, ";command timeout=3600", 3600)]
    [InlineData(null, ";Command Timeout=10", 600)]
    [InlineData(10, ";Default Timeout=3600", 600)]
    public void A_scan_gets_ten_minutes_or_the_longer_time_of_the_host(
        int? configured,
        string connection,
        int expected
    )
    {
        using var database = new SqliteConnection(
            "Data Source=:memory:" + connection
        );

        Assert.Equal(expected, RecoveryWork.ScanTimeout(configured, database));
    }

    [Theory]
    [InlineData("Host=localhost", 600)]
    [InlineData("Host=localhost;Command Timeout=3600", 3600)]
    [InlineData("Host=localhost;CommandTimeout=0", 0)]
    public void A_scan_reads_the_time_of_a_postgres_connection(
        string connection,
        int expected
    )
    {
        using var database = new NpgsqlConnection(connection);

        Assert.Equal(expected, RecoveryWork.ScanTimeout(null, database));
    }

    [Fact]
    public async Task A_step_changes_every_row_and_renews_the_lease_before_each_page()
    {
        var run = new FakeRecoveryContext();

        RecoveryStepResult result = await RunAsync(run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(Rows, result.Counts["ended"]);
        Assert.Equal(0, await LiveAsync());
        // Three pages, and the one that finds nothing.
        Assert.Equal(4, run.Continued);
        Assert.Equal(
            0,
            (await RunAsync(new FakeRecoveryContext())).Counts["ended"]
        );
    }

    [Fact]
    public async Task A_run_that_does_not_apply_counts_and_writes_nothing()
    {
        var run = new FakeRecoveryContext { Apply = false };

        RecoveryStepResult result = await RunAsync(run);

        Assert.Equal(RecoveryOutcome.WouldChange, result.Outcome);
        Assert.Equal(Rows, result.Counts["ended"]);
        Assert.Equal(Rows, await LiveAsync());
        Assert.Equal(0, run.Continued);
    }

    [Fact]
    public async Task A_step_that_loses_the_lease_stops_and_the_next_run_goes_on()
    {
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            RunAsync(new FakeRecoveryContext { LoseLeaseAt = 2 })
        );
        Assert.Equal(Rows - RecoveryWork.PageSize, await LiveAsync());

        RecoveryStepResult result = await RunAsync(new FakeRecoveryContext());

        Assert.Equal(Rows - RecoveryWork.PageSize, result.Counts["ended"]);
        Assert.Equal(0, await LiveAsync());
    }

    [Fact]
    public async Task A_page_that_changes_nothing_fails_instead_of_repeating()
    {
        int pages = 0;
        string[] same = ["same"];

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            RecoveryWork.PagesAsync(
                new FakeRecoveryContext(),
                _ => Task.FromResult(1L),
                (_, _) => Task.FromResult(same),
                (_, _) =>
                {
                    Assert.Equal(1, ++pages);
                    return Task.CompletedTask;
                },
                default
            )
        );

        Assert.Equal(1, pages);
    }

    // A row before the last key is found by the read from the start, and one
    // that does not change does not make the pages go round for ever.
    [Fact]
    public async Task Pages_that_go_onward_end_with_a_read_from_the_start()
    {
        SortedSet<int> left = [.. Enumerable.Range(1, 1200)];
        List<int> from = [];

        long changed = await PagesAsync(keys =>
        {
            left.ExceptWith(keys);
            if (keys[0] == 501)
            {
                left.Add(3);
            }
        });

        Assert.Equal(1201, changed);
        Assert.Equal([0, 500, 1000, 1200, 0, 0], from);
        Assert.Empty(left);

        left = [.. Enumerable.Range(1, 1200)];
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            PagesAsync(_ => { })
        );

        Task<long> PagesAsync(Action<int[]> change) =>
            RecoveryWork.PagesAsync(
                new FakeRecoveryContext(),
                _ => Task.FromResult(0L),
                RecoveryWork.Onward<int>(
                    (size, _) => ReadAsync(0, size),
                    (last, size, _) => ReadAsync(last, size)
                ),
                (keys, _) =>
                {
                    change(keys);
                    return Task.CompletedTask;
                },
                default
            );

        Task<int[]> ReadAsync(int after, int size)
        {
            from.Add(after);
            return Task.FromResult(
                left.Where(key => key > after).Take(size).ToArray()
            );
        }
    }

    [Fact]
    public async Task The_first_registration_of_a_store_brings_its_step_once()
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();

        IRecoveryStep step = Assert.Single(
            scope.ServiceProvider.GetServices<IRecoveryStep>()
        );

        Assert.True(await step.AppliesAsync(default));
    }

    [Fact]
    public async Task A_step_does_not_apply_to_a_context_without_its_table()
    {
        await using ServiceProvider services = new ServiceCollection()
            .AddDbContextFactory<EmptyDb>(options =>
                options.UseSqlite("Data Source=/none/none.db")
            )
            .AddLinkStore<EmptyDb>()
            .BuildServiceProvider();
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        Assert.False(
            await scope
                .ServiceProvider.GetRequiredService<IRecoveryStep>()
                .AppliesAsync(default)
        );
    }

    // Validation at build looks into the constructor of a registered type,
    // and a host without the recovery may lack what only its steps use.
    [Fact]
    public async Task A_host_that_validates_its_container_needs_nothing_for_the_step()
    {
        await using ServiceProvider services = new ServiceCollection()
            .AddLinkStore<LinksDb>()
            .BuildServiceProvider(
                new ServiceProviderOptions
                {
                    ValidateOnBuild = true,
                    ValidateScopes = true,
                }
            );

        Assert.NotNull(services);
    }

    [Theory]
    [InlineData(true, RecoveryPurpose.Production)]
    [InlineData(false, RecoveryPurpose.Copy)]
    public async Task The_fake_has_no_events_without_a_history_and_in_a_copy(
        bool noHistory,
        RecoveryPurpose purpose
    )
    {
        RecoveryEvent[] history = [new ApiKeyRevoked("key-id")];
        var known = new FakeRecoveryContext { History = history };
        var unknown = new FakeRecoveryContext
        {
            History = history,
            NoHistory = noHistory,
            Purpose = purpose,
        };

        Assert.Equal(history, await known.HistoryAsync(default).ToListAsync());
        Assert.Empty(await unknown.HistoryAsync(default).ToListAsync());
    }

    private async Task<RecoveryStepResult> RunAsync(RecoveryContext run)
    {
        await using AsyncServiceScope scope = _services.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IRecoveryStep>()
            .RunAsync(run, default);
    }

    private async Task<int> LiveAsync()
    {
        await using LinksDb context = await OpenAsync();
        return await context.Set<LinkRecord>().CountAsync(row => !row.Ended);
    }

    private Task<LinksDb> OpenAsync() =>
        _services
            .GetRequiredService<IDbContextFactory<LinksDb>>()
            .CreateDbContextAsync();
}

internal static class LinkStoreRegistration
{
    public static IServiceCollection AddLinkStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, LinkRecovery>(
                provider => new LinkRecovery(async token =>
                    await provider
                        .GetRequiredService<IDbContextFactory<TContext>>()
                        .CreateDbContextAsync(token)
                )
            )
        );
        return services;
    }
}

internal sealed class LinkRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open
) : IRecoveryStep
{
    public string Name => "tests.links";

    public RecoveryStage Stage => RecoveryStage.Access;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(LinkRecord)) is not null;
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        IQueryable<LinkRecord> live = database
            .Set<LinkRecord>()
            .Where(row => !row.Ended);
        long ended = await RecoveryWork.PagesAsync(
            context,
            token => live.LongCountAsync(token),
            (size, token) =>
                live.OrderBy(row => row.Id)
                    .Select(row => row.Id)
                    .Take(size)
                    .ToArrayAsync(token),
            (ids, token) =>
                live.Where(row => ids.Contains(row.Id))
                    .ExecuteUpdateAsync(
                        update => update.SetProperty(row => row.Ended, true),
                        token
                    ),
            cancellationToken
        );
        return RecoveryWork.Result(context, ("ended", ended));
    }
}

internal sealed class LinkRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();

    public bool Ended { get; set; }
}

internal sealed class LinksDb(DbContextOptions<LinksDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.Entity<LinkRecord>();
}

internal sealed class EmptyDb(DbContextOptions<EmptyDb> options)
    : DbContext(options);
