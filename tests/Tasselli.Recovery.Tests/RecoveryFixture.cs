using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Recovery;
using Tasselli.Recovery.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// One database, on a SQLite file or on the test server, and the processes that
// open it. The clock starts an hour after the restore point.
internal sealed class RecoveryFixture : IAsyncDisposable
{
    public static readonly DateTimeOffset RestorePoint =
        FakeRecoveryContext.RestorePoint;

    private readonly List<ServiceProvider> _processes = [];
    private readonly string? _file;
    private readonly string _connection;
    private readonly bool _server;

    public WaitClock Clock { get; } = new(RestorePoint.AddHours(1));

    public CommandLog Commands { get; } = new();

    private RecoveryFixture(bool server)
    {
        _server = server;
        if (server)
        {
            _connection = TestServer.ConnectionString(
                TestServer.NewDatabase("recovery")
            );
        }
        else
        {
            _file = Path.Combine(
                Path.GetTempPath(),
                "tasselli-recovery-" + Guid.NewGuid().ToString("N") + ".db"
            );
            _connection = "Data Source=" + _file + ";Pooling=False";
        }
    }

    public static async Task<RecoveryFixture> CreateAsync(bool server = false)
    {
        var fixture = new RecoveryFixture(server);
        await using RecoveryDb context = fixture.Open();
        await context.Database.EnsureCreatedAsync();
        return fixture;
    }

    // The request most tests run: applied, stopped half an hour later.
    public static RecoveryRequest Request() =>
        new(RestorePoint, "ops:restore")
        {
            StoppedAt = RestorePoint.AddMinutes(30),
            Apply = true,
        };

    public void Use(DbContextOptionsBuilder options)
    {
        if (_server)
        {
            TestServer.UseConnection(options, _connection);
        }
        else
        {
            options.UseSqlite(_connection, sqlite =>
                sqlite.ExecutionStrategy(dependencies => new RetryingStrategy(
                    dependencies
                ))
            );
        }
        options.AddInterceptors(Commands);
    }

    public RecoveryDb Open()
    {
        var options = new DbContextOptionsBuilder<RecoveryDb>();
        Use(options);
        return new(options.Options);
    }

    // The registrations of a process with these steps. It has a history, and
    // expects the generation 1 of production.
    public IServiceCollection Services(
        IEnumerable<IRecoveryStep> steps,
        Action<RecoveryOptions>? configure = null,
        IRecoveryHistory? history = null
    )
    {
        IServiceCollection services = new ServiceCollection()
            .AddLogging()
            .AddSingleton<TimeProvider>(Clock)
            .AddDbContextFactory<RecoveryDb>(Use)
            .AddTasselliRecovery<RecoveryDb>(options =>
            {
                options.Environment = "production";
                options.Generation = 1;
                configure?.Invoke(options);
            })
            .AddSingleton(history ?? new FakeHistory());
        foreach (IRecoveryStep step in steps)
        {
            if (step is FakeErasure)
            {
                services.RemoveErasure();
            }
            services.AddSingleton(step);
        }
        return services;
    }

    public ServiceProvider Process(
        IEnumerable<IRecoveryStep> steps,
        Action<RecoveryOptions>? configure = null,
        IRecoveryHistory? history = null
    ) => Build(Services(steps, configure, history));

    public ServiceProvider Build(IServiceCollection services)
    {
        ServiceProvider process = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        _processes.Add(process);
        return process;
    }

    public async Task<RecoveryStateRecord?> RowAsync()
    {
        await using RecoveryDb context = Open();
        return await context
            .Set<RecoveryStateRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync();
    }

    // The row of a database whose last recovery is an earlier one.
    public async Task SeedAsync(
        string environment = "production",
        int generation = 0,
        Action<RecoveryStateRecord>? change = null
    )
    {
        var row = new RecoveryStateRecord
        {
            Environment = environment,
            Generation = generation,
            Steps = "{}",
        };
        change?.Invoke(row);
        await using RecoveryDb context = Open();
        context.Add(row);
        await context.SaveChangesAsync();
    }

    public async Task<string[]> MarksAsync() =>
        [
            .. new RecoveryState
            {
                Environment = "",
                Steps = (await RowAsync())!.Steps,
            }
                .Marks()
                .Select(mark => $"{mark.Key}:{mark.Value.State}"),
        ];

    public async ValueTask DisposeAsync()
    {
        foreach (ServiceProvider process in _processes)
        {
            await process.DisposeAsync();
        }
        if (_server)
        {
            await using RecoveryDb context = Open();
            await context.Database.EnsureDeletedAsync();
        }
        if (_file is not null)
        {
            File.Delete(_file);
        }
    }
}

internal static class RecoveryProcess
{
    // Takes out the step of the erasures that AddTasselliRecovery adds.
    public static void RemoveErasure(this IServiceCollection services)
    {
        foreach (
            ServiceDescriptor step in services
                .Where(item =>
                    item.ImplementationFactory
                    is Func<IServiceProvider, ErasureRecovery>
                )
                .ToArray()
        )
        {
            services.Remove(step);
        }
    }

    public static async Task<RecoveryReport> RunAsync(
        this ServiceProvider process,
        RecoveryRequest request,
        CancellationToken cancellationToken = default
    )
    {
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        return await scope
            .ServiceProvider.GetRequiredService<IRecoveryRunner>()
            .RunAsync(request, cancellationToken);
    }

    public static async Task AcknowledgeAsync(
        this ServiceProvider process,
        string step,
        string actor = "ops:upgrade"
    )
    {
        await using AsyncServiceScope scope = process.CreateAsyncScope();
        await scope
            .ServiceProvider.GetRequiredService<IRecoveryRunner>()
            .AcknowledgeStepAsync(step, actor);
    }

    // What the host does before it starts anything else.
    public static Task StartAsync(this ServiceProvider process) =>
        process
            .GetServices<Microsoft.Extensions.Hosting.IHostedService>()
            .OfType<RecoveryStartCheck>()
            .Single()
            .StartingAsync(default);
}

internal sealed class RecoveryDb(DbContextOptions<RecoveryDb> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyTasselliRecovery().ApplyTasselliAuditTables();
}

internal class FakeStep(string name, RecoveryStage stage = RecoveryStage.Access)
    : IRecoveryStep
{
    public string Name => name;

    public RecoveryStage Stage => stage;

    public bool Applies { get; init; } = true;

    public DateTimeOffset? Newest { get; init; }

    // What the step does; without it, it is done.
    public Func<
        RecoveryContext,
        CancellationToken,
        Task<RecoveryStepResult>
    >? Work { get; set; }

    public List<RecoveryContext> Runs { get; } = [];

    public ValueTask<bool> AppliesAsync(CancellationToken cancellationToken) =>
        new(Applies);

    public Task<DateTimeOffset?> NewestRowAsync(
        CancellationToken cancellationToken
    ) => Task.FromResult(Newest);

    public Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        Runs.Add(context);
        return Work is { } work
            ? work(context, cancellationToken)
            : Task.FromResult(RecoveryWork.Result(context, ("ended", 2)));
    }

    public static RecoveryStepResult Answer(
        RecoveryOutcome outcome,
        long left = 1
    ) =>
        new(outcome, ImmutableDictionary<string, long>.Empty.Add("left", left));
}

internal sealed class FakeErasure(params string[] parts)
    : FakeStep(RecoverySteps.Erasure, RecoveryStage.Erasure),
        IRecoveryErasureStep
{
    public IReadOnlyCollection<string> Parts => parts;

    public IReadOnlyCollection<Guid> Incomplete { get; init; } = [];
}

internal sealed class FakeHistory(params RecoveryEvent[] events)
    : IRecoveryHistory
{
    // Thrown after the events.
    public Exception? Failure { get; init; }

    public DateTimeOffset? Newest { get; init; }

    public List<DateTimeOffset> Reads { get; } = [];

    public Task<DateTimeOffset?> NewestAsync(
        CancellationToken cancellationToken
    ) => Task.FromResult(Newest);

    public async IAsyncEnumerable<RecoveryEvent> ReadAsync(
        DateTimeOffset since,
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        Reads.Add(since);
        foreach (RecoveryEvent item in events)
        {
            await Task.Yield();
            yield return item;
        }
        if (Failure is not null)
        {
            throw Failure;
        }
    }
}

// The time moves when a test moves it, and when somebody waits: a timer ends
// at once and the clock is then at its end.
internal sealed class WaitClock(DateTimeOffset start) : TimeProvider
{
    private readonly Lock _gate = new();
    private DateTimeOffset _now = start;

    public List<TimeSpan> Waits { get; } = [];

    // Runs before each wait.
    public Action? Waiting { get; set; }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
        {
            return _now;
        }
    }

    public void Advance(TimeSpan by)
    {
        lock (_gate)
        {
            _now += by;
        }
    }

    public override ITimer CreateTimer(
        TimerCallback callback,
        object? state,
        TimeSpan dueTime,
        TimeSpan period
    )
    {
        Waiting?.Invoke();
        Waits.Add(dueTime);
        Advance(dueTime);
        return new Timer(callback, state, TimeSpan.Zero, period);
    }
}

// Every command text, and one that reaches the database while its answer is
// lost.
internal sealed class CommandLog : DbCommandInterceptor
{
    private int _lose;

    public ConcurrentQueue<string> Texts { get; } = [];

    public IEnumerable<string> Writes => Texts.Where(IsWrite);

    // Runs once, right before the next command that writes recovery_state.
    public Action? Writing { get; set; }

    // Whether the write that loses its answer did not come yet.
    public bool Loses => Volatile.Read(ref _lose) == 1;

    // The next command that writes recovery_state.
    public void LoseAnswer() => Volatile.Write(ref _lose, 1);

    public override InterceptionResult<DbDataReader> ReaderExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result
    ) => Log(command, result);

    public override ValueTask<
        InterceptionResult<DbDataReader>
    > ReaderExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<DbDataReader> result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(Log(command, result));

    public override InterceptionResult<int> NonQueryExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result
    ) => Log(command, result);

    public override ValueTask<InterceptionResult<int>> NonQueryExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(Log(command, result));

    public override InterceptionResult<object> ScalarExecuting(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result
    ) => Log(command, result);

    public override ValueTask<InterceptionResult<object>> ScalarExecutingAsync(
        DbCommand command,
        CommandEventData eventData,
        InterceptionResult<object> result,
        CancellationToken cancellationToken = default
    ) => ValueTask.FromResult(Log(command, result));

    public override ValueTask<int> NonQueryExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    )
    {
        Lose(command);
        return ValueTask.FromResult(result);
    }

    public override ValueTask<DbDataReader> ReaderExecutedAsync(
        DbCommand command,
        CommandExecutedEventData eventData,
        DbDataReader result,
        CancellationToken cancellationToken = default
    )
    {
        Lose(command);
        return ValueTask.FromResult(result);
    }

    private static bool IsWrite(string text) =>
        !text.TrimStart()
            .StartsWith("SELECT", StringComparison.OrdinalIgnoreCase);

    private T Log<T>(DbCommand command, T result)
    {
        Texts.Enqueue(command.CommandText);
        if (
            Writing is { } writing
            && command.CommandText.Contains("recovery_state")
            && IsWrite(command.CommandText)
        )
        {
            Writing = null;
            writing();
        }
        return result;
    }

    private void Lose(DbCommand command)
    {
        if (
            command.CommandText.Contains("recovery_state")
            && IsWrite(command.CommandText)
            && Interlocked.Exchange(ref _lose, 0) == 1
        )
        {
            throw new TransientDbException();
        }
    }
}
