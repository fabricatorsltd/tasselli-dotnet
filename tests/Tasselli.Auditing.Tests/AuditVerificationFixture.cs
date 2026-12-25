using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

internal sealed class VerificationContext(
    DbContextOptions<VerificationContext> options
) : AccessChainContextBase(options, true)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyTasselliAuditVerifications();
    }
}

// The access source with hooks into what a verification reads.
internal sealed class HookedSource(IAuditChainSource inner) : IAuditChainSource
{
    private int _origins;

    /// <summary>Runs before the first sealed item of each walk is read.</summary>
    public Func<Task>? BeforeWalk { get; set; }

    /// <summary>Runs after the first sealed item of each walk.</summary>
    public Func<CancellationToken, Task>? DuringWalk { get; set; }

    /// <summary>The origin of the nth read; the chain's own when unset.</summary>
    public Func<int, AuditRetirement?>? Origin { get; set; }

    public IReadOnlyList<AuditCheckpoint> MoreCheckpoints { get; set; } = [];

    public AuditStream Stream => inner.Stream;

    public async IAsyncEnumerable<AuditChainItem> ReadSealedAsync(
        string chainId,
        long fromSequence,
        long toSequence,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        if (BeforeWalk is { } before)
        {
            await before();
        }
        bool first = true;
        await foreach (
            AuditChainItem item in inner.ReadSealedAsync(
                chainId,
                fromSequence,
                toSequence,
                cancellationToken
            )
        )
        {
            yield return item;
            if (first && DuringWalk is { } hook)
            {
                first = false;
                await hook(cancellationToken);
            }
        }
    }

    public async IAsyncEnumerable<AuditCheckpoint> ReadCheckpointsAsync(
        string chainId,
        [EnumeratorCancellation] CancellationToken cancellationToken
    )
    {
        await foreach (
            AuditCheckpoint checkpoint in inner.ReadCheckpointsAsync(
                chainId,
                cancellationToken
            )
        )
        {
            yield return checkpoint;
        }
        foreach (AuditCheckpoint checkpoint in MoreCheckpoints)
        {
            yield return checkpoint;
        }
    }

    public Task<AuditRetirement?> ReadOriginAsync(
        string chainId,
        CancellationToken cancellationToken
    )
    {
        int read = Interlocked.Increment(ref _origins);
        return Origin is { } origin
            ? Task.FromResult(origin(read))
            : inner.ReadOriginAsync(chainId, cancellationToken);
    }

    public Task<AuditChainItem?> FindSealAsync(
        Guid entryId,
        CancellationToken cancellationToken
    ) => inner.FindSealAsync(entryId, cancellationToken);

    public Task<long> CountSealedAsync(
        string chainId,
        long toSequence,
        CancellationToken cancellationToken
    ) => inner.CountSealedAsync(chainId, toSequence, cancellationToken);

    public Task<AuditChainHead?> ReadHeadAsync(
        string chainId,
        CancellationToken cancellationToken
    ) => inner.ReadHeadAsync(chainId, cancellationToken);

    public Task<AuditCheckpoint?> LastCheckpointAsync(
        string chainId,
        CancellationToken cancellationToken
    ) => inner.LastCheckpointAsync(chainId, cancellationToken);

    public Task<IReadOnlyList<string>> ListPendingChainsAsync(
        int limit,
        CancellationToken cancellationToken
    ) => inner.ListPendingChainsAsync(limit, cancellationToken);

    public Task<IReadOnlyList<string>> ListUncheckpointedChainsAsync(
        int limit,
        CancellationToken cancellationToken
    ) => inner.ListUncheckpointedChainsAsync(limit, cancellationToken);

    public Task<AuditChainHead?> TryLeaseAsync(
        string chainId,
        string owner,
        long nowUtcTicks,
        long leaseUntilUtcTicks,
        CancellationToken cancellationToken
    ) =>
        inner.TryLeaseAsync(
            chainId,
            owner,
            nowUtcTicks,
            leaseUntilUtcTicks,
            cancellationToken
        );

    public Task ReleaseAsync(
        string chainId,
        string owner,
        CancellationToken cancellationToken
    ) => inner.ReleaseAsync(chainId, owner, cancellationToken);

    public Task<IReadOnlyList<AuditChainCandidate>> ReadPendingAsync(
        string chainId,
        int batchSize,
        CancellationToken cancellationToken
    ) => inner.ReadPendingAsync(chainId, batchSize, cancellationToken);

    public Task<bool> CommitAsync(
        AuditChainHead lease,
        string owner,
        IReadOnlyList<AuditSeal> seals,
        CancellationToken cancellationToken
    ) => inner.CommitAsync(lease, owner, seals, cancellationToken);

    public Task<bool> AddCheckpointAsync(
        AuditCheckpoint checkpoint,
        CancellationToken cancellationToken
    ) => inner.AddCheckpointAsync(checkpoint, cancellationToken);

    public Task SetCheckpointReceiptAsync(
        Guid checkpointId,
        string receipt,
        CancellationToken cancellationToken
    ) =>
        inner.SetCheckpointReceiptAsync(
            checkpointId,
            receipt,
            cancellationToken
        );

    public Task<(long From, long To)?> FindSequenceRangeAsync(
        string chainId,
        long fromUtcTicks,
        long toUtcTicks,
        CancellationToken cancellationToken
    ) =>
        inner.FindSequenceRangeAsync(
            chainId,
            fromUtcTicks,
            toUtcTicks,
            cancellationToken
        );
}

// Fails the audit event while Broken is set.
internal sealed class SwitchRecorder : IAuditInspectionRecorder
{
    public bool Broken { get; set; }

    public ValueTask RecordAsync(
        AuditInspection inspection,
        CancellationToken cancellationToken
    ) =>
        Broken
            ? throw new InvalidOperationException("Injected recorder failure.")
            : ValueTask.CompletedTask;
}

// A sealed access chain with a checkpoint and the registered feature.
internal sealed class VerificationFixture : IAsyncDisposable
{
    public const string Chain = "Access:default";

    public static readonly AuditVerificationOwner Ada = new("ada", null);

    public AccessChainFixture<VerificationContext> Database { get; }

    public HookedSource Source { get; }

    public SwitchRecorder Recorder { get; } = new();

    public ServiceProvider Services { get; }

    public IAuditVerifications Verifications =>
        Services.GetRequiredService<IAuditVerifications>();

    private VerificationFixture(bool postgres)
    {
        Database = new(options => new(options), postgres, true, null, null);
        Source = new(Database.Source);
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddSingleton<TimeProvider>(Database.Clock);
        services.AddSingleton<IDbContextFactory<VerificationContext>>(Database);
        services.AddSingleton(Database.StateProtector);
        services.AddSingleton<IAuditChainSource>(Source);
        services.AddSingleton<IAuditCheckpointSigner>(Database.Signer);
        services.AddTasselliAuditExport();
        // First, so that its failure leaves no event.
        services.AddSingleton<IAuditInspectionRecorder>(Recorder);
        services.AddTasselliAuditInspectionRecorder<VerificationContext>();
        services.AddTasselliAuditVerifications<VerificationContext>();
        Services = services.BuildServiceProvider();
    }

    public static async Task<VerificationFixture> CreateAsync(
        bool postgres,
        int entries = 4
    )
    {
        var fixture = new VerificationFixture(postgres);
        await fixture.Database.InitializeAsync();
        await fixture.AddEntriesAsync(entries);
        await fixture.Database.SignHeadAsync();
        return fixture;
    }

    public async Task AddEntriesAsync(int count)
    {
        for (int index = 0; index < count; index++)
        {
            await Database.FailAsync();
        }
        await Database.SealAsync();
    }

    public AuditVerificationWorker<VerificationContext> Worker(
        TimeSpan? maximumDuration = null,
        TimeSpan? renewEvery = null,
        TimeSpan? retention = null
    )
    {
        var options = new AuditVerificationWorkerOptions();
        if (retention is { } kept)
        {
            options.Retention = kept;
        }
        if (maximumDuration is { } maximum)
        {
            options.MaximumDuration = maximum;
        }
        return new(
            Database,
            Services.GetRequiredService<IServiceScopeFactory>(),
            Options.Create(options),
            Database.Clock,
            NullLogger<AuditVerificationWorker<VerificationContext>>.Instance
        )
        {
            RenewEvery = renewEvery ?? TimeSpan.FromMilliseconds(20),
        };
    }

    public async Task<bool> RunAsync()
    {
        using AuditVerificationWorker<VerificationContext> worker = Worker();
        return await worker.RunOnceAsync(default);
    }

    public async Task<Guid> StartAsync(
        AuditVerificationOwner? owner = null,
        long? to = null
    ) =>
        (
            await Verifications.StartAsync(
                new(Chain, owner ?? Ada) { ToSequence = to },
                default
            )
        )
            .Status!
            .Id;

    public Task<AuditVerificationStatus?> FindAsync(
        Guid id,
        AuditVerificationOwner? owner = null
    ) => Verifications.FindAsync(id, Chain, owner ?? Ada, default);

    public async Task<List<AuditVerificationRecord>> RowsAsync()
    {
        await using VerificationContext context = Database.CreateDbContext();
        return await context
            .Set<AuditVerificationRecord>()
            .AsNoTracking()
            .ToListAsync();
    }

    public async Task ChangeAsync(
        Func<IQueryable<AuditVerificationRecord>, Task<int>> change
    )
    {
        await using VerificationContext context = Database.CreateDbContext();
        Assert.Equal(1, await change(context.Set<AuditVerificationRecord>()));
    }

    public Task<int> EventsAsync() =>
        Database.CountAsync(AuditInspection.Verified);

    public async ValueTask DisposeAsync()
    {
        await Services.DisposeAsync();
        await Database.DisposeAsync();
    }
}
