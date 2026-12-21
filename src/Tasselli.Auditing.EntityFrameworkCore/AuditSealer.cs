using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;

namespace Tasselli.Auditing.EntityFrameworkCore;

public sealed class AuditSealerOptions
{
    internal static readonly TimeSpan DefaultIdleInterval =
        TimeSpan.FromSeconds(5);

    private TimeSpan? _idleInterval;

    public int BatchSize { get; set; } = 500;

    /// <summary>Interval after a pass that found entries to seal, or that failed; default 1 second.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>Ceiling of the doubling interval while no target has entries to seal, so the longest a new entry waits for a pass; default 5 seconds, or PollInterval when that is longer.</summary>
    public TimeSpan IdleInterval
    {
        get =>
            _idleInterval
            ?? (
                PollInterval > DefaultIdleInterval
                    ? PollInterval
                    : DefaultIdleInterval
            );
        set
        {
            // The configuration binder writes back the default it read; kept
            // unset, it still follows a PollInterval set later.
            if (value != IdleInterval)
            {
                _idleInterval = value;
            }
        }
    }

    public TimeSpan LeaseDuration { get; set; } = TimeSpan.FromSeconds(30);

    public long CheckpointEvery { get; set; } = 10_000;

    public TimeSpan CheckpointInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How often the hosted sealer scans for idle chains due a checkpoint; default 5 minutes. SealPendingAsync always scans.</summary>
    public TimeSpan CheckpointScanInterval { get; set; } =
        TimeSpan.FromMinutes(5);

    /// <summary>Orphan check and pending cleanup cadence.</summary>
    public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromDays(1);

    /// <summary>An entry older than this with neither seal nor pending row is an orphan.</summary>
    public TimeSpan OrphanAge { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How far back the orphan check looks.</summary>
    public TimeSpan OrphanWindow { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Chains sealed per pass.</summary>
    public int ChainsPerPass { get; set; } = 100;

    /// <summary>
    /// Refuses start when no sealerContextFactory gave the sealer a factory of
    /// its own, instead of sealing through the application factory with a
    /// warning. Set it when the application principal cannot write seals, such
    /// as an insert-only role under row-level security.
    /// </summary>
    public bool RequireSealerContextFactory { get; set; }

    /// <summary>PEM keys for the default signer; unused when the host registers an IAuditCheckpointSigner.</summary>
    public AuditCheckpointSigningOptions Signing { get; set; } = new();

    public bool IsValid() =>
        Settings().IsValid()
        && PollInterval >= TimeSpan.FromMilliseconds(10)
        && IdleInterval >= PollInterval
        && CheckpointScanInterval >= TimeSpan.FromSeconds(1)
        && MaintenanceInterval >= TimeSpan.FromMinutes(1)
        && OrphanAge >= TimeSpan.FromMinutes(1)
        && OrphanWindow > OrphanAge
        && ChainsPerPass is >= 1 and <= 10_000
        && Signing is not null;

    internal AuditSealerSettings Settings() =>
        new()
        {
            BatchSize = BatchSize,
            LeaseDuration = LeaseDuration,
            CheckpointEvery = CheckpointEvery,
            CheckpointInterval = CheckpointInterval,
        };
}

/// <summary>The sealer's own context factory (sealer database principal) and whether it fell back to the application one.</summary>
public sealed class AuditSealerContextFactory<TContext>(
    IDbContextFactory<TContext> factory,
    bool shared
)
    where TContext : DbContext
{
    public IDbContextFactory<TContext> Factory { get; } = factory;

    public bool Shared { get; } = shared;
}

/// <summary>
/// Hosted sealer: seals every registered target chain by chain, writes
/// checkpoints when due and runs the maintenance checks. Hosts with their own
/// scheduler call SealPendingAsync or SealAsync instead.
/// </summary>
public sealed class AuditSealer(
    IEnumerable<AuditSealingTarget> targets,
    IEnumerable<IAuditMaintenance> maintenance,
    IOptions<AuditSealerOptions> options,
    IAuditCheckpointSigner signer,
    IEnumerable<IAuditCheckpointAnchor> anchors,
    TimeProvider clock,
    ILogger<AuditSealer> logger,
    AuditVerificationKeys? keys = null
) : BackgroundService
{
    private readonly AuditSealingTarget[] _targets = [.. targets];
    private readonly IAuditMaintenance[] _maintenance = [.. maintenance];
    private readonly AuditChainSealer _sealer = new(
        options.Value.Settings(),
        signer,
        anchors,
        clock,
        keys?.Keys
    );

    /// <summary>Unique per sealer instance; the lease owner.</summary>
    public string Owner { get; } =
        Environment.MachineName[..Math.Min(64, Environment.MachineName.Length)]
        + ":"
        + Guid.NewGuid().ToString("N");

    /// <summary>Seals every chain with pending entries in every target; returns entries sealed.</summary>
    public async Task<long> SealPendingAsync(
        CancellationToken cancellationToken = default
    ) => (await SealPassAsync(null, cancellationToken)).Sealed;

    /// <summary>Seals one chain of the given source (database per tenant: one source per tenant factory).</summary>
    public Task<long> SealAsync(
        IAuditChainSource source,
        string chainId,
        CancellationToken cancellationToken = default
    ) => _sealer.SealAsync(source, chainId, Owner, cancellationToken);

    /// <summary>Seals one Records chain through the given context factory.</summary>
    public Task<long> SealAsync<TContext>(
        IDbContextFactory<TContext> factory,
        string chainId,
        CancellationToken cancellationToken = default
    )
        where TContext : DbContext =>
        SealAsync(
            new EfRecordsChainSource<TContext>(factory),
            chainId,
            cancellationToken
        );

    /// <summary>Writes a checkpoint for the chain when one is due.</summary>
    public Task<AuditCheckpoint?> CheckpointAsync(
        IAuditChainSource source,
        string chainId,
        CancellationToken cancellationToken = default
    ) => _sealer.CheckpointAsync(source, chainId, cancellationToken);

    public async Task MaintainAsync(
        CancellationToken cancellationToken = default
    )
    {
        foreach (IAuditMaintenance item in _maintenance)
        {
            await item.MaintainAsync(cancellationToken);
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        AuditSealerOptions settings = options.Value;
        long maintenance =
            clock.GetUtcNow().UtcTicks + settings.OrphanAge.Ticks;
        CheckpointScanGate[] scans =
        [
            .. _targets.Select(_ => new CheckpointScanGate()),
        ];
        using PeriodicTimer timer = new(settings.PollInterval, clock);
        try
        {
            do
            {
                bool idle = false;
                try
                {
                    (_, bool work) = await SealPassAsync(scans, stoppingToken);
                    if (clock.GetUtcNow().UtcTicks >= maintenance)
                    {
                        maintenance =
                            clock.GetUtcNow().UtcTicks
                            + settings.MaintenanceInterval.Ticks;
                        await MaintainAsync(stoppingToken);
                    }
                    idle = !work;
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "Audit sealing failed with {ErrorType}.",
                        error.GetType().Name
                    );
                }
                SealingTargets.Pace(
                    timer,
                    idle,
                    settings.PollInterval,
                    settings.IdleInterval
                );
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    private Task<(long Sealed, bool Work)> SealPassAsync(
        CheckpointScanGate[]? scans,
        CancellationToken cancellationToken
    ) =>
        SealingTargets.PassAsync(
            _targets,
            _sealer,
            Owner,
            options.Value.ChainsPerPass,
            scans,
            options.Value.PollInterval,
            options.Value.CheckpointScanInterval,
            clock,
            cancellationToken
        );
}

/// <summary>
/// Orphan detection, requeue and cleanup of rejected pending rows for the
/// Records stream. The cleanup runs on the sealer factory; the orphan count
/// and requeue on the maintenance factory given to AddTasselliAuditSealer, or
/// else the application factory, whose principal holds INSERT on audit_pending.
/// </summary>
public sealed class AuditTrailMaintenance<TContext>(
    AuditSealerContextFactory<TContext> sealer,
    IDbContextFactory<TContext> application,
    IOptions<AuditSealerOptions> options,
    TimeProvider clock,
    ILogger<AuditTrailMaintenance<TContext>> logger
) : IAuditMaintenance
    where TContext : DbContext
{
    private readonly AuditRecordsMaintenance _records = new(
        async cancellationToken =>
            await application.CreateDbContextAsync(cancellationToken),
        async cancellationToken =>
            await sealer.Factory.CreateDbContextAsync(cancellationToken),
        options.Value.OrphanAge,
        options.Value.OrphanWindow,
        clock,
        logger
    );

    public Task MaintainAsync(CancellationToken cancellationToken) =>
        _records.MaintainAsync(cancellationToken);

    public Task<long> CountOrphansAsync(CancellationToken cancellationToken) =>
        _records.CountOrphansAsync(cancellationToken);

    /// <summary>Re-inserts pending rows for orphaned entries; returns how many.</summary>
    public Task<long> RequeueOrphansAsync(
        CancellationToken cancellationToken = default
    ) => _records.RequeueOrphansAsync(cancellationToken);

    /// <summary>
    /// Deletes pending rows recorded within OrphanWindow and older than
    /// OrphanAge that point to no entry of their chain, or to an entry
    /// already sealed; returns how many.
    /// </summary>
    public Task<int> CleanupPendingAsync(
        CancellationToken cancellationToken = default
    ) => _records.CleanupPendingAsync(cancellationToken);
}

// The maintenance of one database's Records tables, over two openers: the
// application principal reads and requeues, the sealer principal cleans up.
internal sealed class AuditRecordsMaintenance(
    Func<CancellationToken, ValueTask<DbContext>> application,
    Func<CancellationToken, ValueTask<DbContext>> sealer,
    TimeSpan orphanAge,
    TimeSpan orphanWindow,
    TimeProvider clock,
    ILogger logger
)
{
    private const int PageSize = 500;

    public async Task MaintainAsync(CancellationToken cancellationToken)
    {
        long orphans = await CountOrphansAsync(cancellationToken);
        if (orphans > 0)
        {
            AuditMetrics.OrphanEntries.Add(orphans);
            logger.LogWarning(
                "{Count} audit entries have neither a seal nor a pending row.",
                orphans
            );
        }
        int rejected = await CleanupPendingAsync(cancellationToken);
        if (rejected > 0)
        {
            AuditMetrics.PendingRejected.Add(rejected);
            logger.LogWarning(
                "{Count} audit pending rows matched no entry and were removed.",
                rejected
            );
        }
    }

    public async Task<long> CountOrphansAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await application(cancellationToken);
        return await Orphans(context).LongCountAsync(cancellationToken);
    }

    public async Task<long> RequeueOrphansAsync(
        CancellationToken cancellationToken
    )
    {
        long total = 0;
        while (true)
        {
            await using DbContext context = await application(
                cancellationToken
            );
            List<AuditPendingRecord> page = await Orphans(context)
                .OrderBy(entry => entry.RecordedUtcTicks)
                .Take(PageSize)
                .Select(entry => new AuditPendingRecord
                {
                    EntryId = entry.Id,
                    ChainId = entry.ChainId,
                    RecordedUtcTicks = entry.RecordedUtcTicks,
                })
                .ToListAsync(cancellationToken);
            if (page.Count == 0)
            {
                return total;
            }
            context.AddRange(page);
            try
            {
                await context.SaveChangesAsync(cancellationToken);
                total += page.Count;
            }
            catch (DbUpdateException)
            {
                // A concurrent requeue or seal won the race; the next pass
                // reads the orphans again.
                if (page.Count == 1)
                {
                    return total;
                }
            }
            if (page.Count < PageSize)
            {
                return total;
            }
        }
    }

    public async Task<int> CleanupPendingAsync(
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        long after = now - orphanWindow.Ticks;
        long before = now - orphanAge.Ticks;
        await using DbContext context = await sealer(cancellationToken);
        IQueryable<AuditEntryRecord> entries = context.Set<AuditEntryRecord>();
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();
        return await context
            .Set<AuditPendingRecord>()
            .Where(pending =>
                pending.RecordedUtcTicks >= after
                && pending.RecordedUtcTicks < before
                && (
                    !entries.Any(entry =>
                        entry.Id == pending.EntryId
                        && entry.ChainId == pending.ChainId
                    ) || seals.Any(seal => seal.EntryId == pending.EntryId)
                )
            )
            .ExecuteDeleteAsync(cancellationToken);
    }

    private IQueryable<AuditEntryRecord> Orphans(DbContext context)
    {
        long now = clock.GetUtcNow().UtcTicks;
        long from = now - orphanWindow.Ticks;
        long to = now - orphanAge.Ticks;
        IQueryable<AuditPendingRecord> pending =
            context.Set<AuditPendingRecord>();
        IQueryable<AuditSealRecord> seals = context.Set<AuditSealRecord>();
        return context
            .Set<AuditEntryRecord>()
            .AsNoTracking()
            .Where(entry =>
                entry.RecordedUtcTicks >= from
                && entry.RecordedUtcTicks < to
                && !pending.Any(row => row.EntryId == entry.Id)
                && !seals.Any(seal => seal.EntryId == entry.Id)
            );
    }
}

// One pass over the registered sealing targets, for both hosted sealers.
internal static class SealingTargets
{
    // The most skipped chains a page makes room for.
    private const int MostSkipped = 10_000;

    // Seals the pending chains of every target, then scans it for idle chains
    // due a checkpoint: always without scans, else when the target's gate is
    // due. A target that fails does not stop the others; the first failure is
    // thrown at the end. Work: a chain had pending entries, sealed here or
    // not, or another scan page follows.
    public static async Task<(long Sealed, bool Work)> PassAsync(
        AuditSealingTarget[] targets,
        AuditChainSealer sealer,
        string owner,
        int chainsPerPass,
        CheckpointScanGate[]? scans,
        TimeSpan pollInterval,
        TimeSpan scanInterval,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        long total = 0;
        bool work = false;
        ExceptionDispatchInfo? failure = null;
        for (int position = 0; position < targets.Length; position++)
        {
            IAuditChainSource source = targets[position].Source;
            int database = AuditChainSealer.TargetDatabase(position);
            try
            {
                foreach (
                    string chain in await source.ListPendingChainsAsync(
                        chainsPerPass,
                        cancellationToken
                    )
                )
                {
                    work = true;
                    total += await sealer.SealAsync(
                        source,
                        chain,
                        owner,
                        database,
                        cancellationToken
                    );
                }
                CheckpointScanGate scan = scans?[position] ?? new();
                work |= await scan.RunAsync(
                    () =>
                        ScanAsync(
                            source,
                            sealer,
                            database,
                            chainsPerPass,
                            scan,
                            null,
                            cancellationToken
                        ),
                    pollInterval,
                    scanInterval,
                    clock,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (!cancellationToken.IsCancellationRequested)
            {
                failure ??= ExceptionDispatchInfo.Capture(error);
            }
        }
        failure?.Throw();
        return (total, work);
    }

    // The wait before the next pass: twice the last one after an idle pass, up
    // to the idle interval, else the poll interval. An unchanged period keeps
    // its ticks.
    public static void Pace(
        PeriodicTimer timer,
        bool idle,
        TimeSpan pollInterval,
        TimeSpan idleInterval
    )
    {
        TimeSpan next =
            !idle ? pollInterval
            : timer.Period > idleInterval / 2 ? idleInterval
            : timer.Period * 2;
        if (next != timer.Period)
        {
            timer.Period = next;
        }
    }

    // One page of a scan: a chain that went quiet still gets its interval
    // checkpoint, so its last entries do not stay unsigned. Refused chains,
    // and those not owned, stay listed and may sort first: the page is
    // longer by their number and passes over them. True when more chains may
    // be due: the page was full and signed a chain or found one to skip.
    public static async Task<bool> ScanAsync(
        IAuditChainSource source,
        AuditChainSealer sealer,
        int database,
        int chainsPerPass,
        CheckpointScanGate scan,
        Func<string, bool>? owned,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> skipped = scan.Skipped();
        skipped.UnionWith(sealer.Held(database));
        int limit = chainsPerPass + Math.Min(skipped.Count, MostSkipped);
        IReadOnlyList<string> chains =
            await source.ListUncheckpointedChainsAsync(
                limit,
                cancellationToken
            );
        bool progress = false;
        int visited = 0;
        foreach (string chain in chains)
        {
            if (skipped.Contains(chain))
            {
                continue;
            }
            if (owned is not null && !owned(chain))
            {
                scan.Skip(chain);
                progress = true;
                continue;
            }
            if (visited == chainsPerPass)
            {
                return progress;
            }
            visited++;
            AuditCheckpoint? checkpoint = await sealer.CheckpointAsync(
                source,
                chain,
                database,
                () =>
                {
                    scan.Skip(chain);
                    progress = true;
                },
                cancellationToken
            );
            progress |= checkpoint is not null;
        }
        return progress && chains.Count >= limit;
    }
}

// When a database is scanned for idle chains: once per interval after the
// scan that closed the gate, page by page while it stays open, and after a
// failure with a delay that doubles up to the interval. The first call is
// due, so a restart scans at once.
internal sealed class CheckpointScanGate
{
    private readonly Lock _gate = new();
    private readonly HashSet<string> _skipped = new(StringComparer.Ordinal);
    private long _next;
    private long _delay;

    // Runs one page when due; true when another one follows.
    public async Task<bool> RunAsync(
        Func<Task<bool>> page,
        TimeSpan pollInterval,
        TimeSpan scanInterval,
        TimeProvider clock,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        if (!Due(now, scanInterval.Ticks))
        {
            return false;
        }
        bool more;
        try
        {
            more = await page();
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            Fail(
                clock.GetUtcNow().UtcTicks,
                pollInterval.Ticks,
                scanInterval.Ticks
            );
            throw;
        }
        if (more)
        {
            lock (_gate)
            {
                _delay = 0;
            }
        }
        else
        {
            Close(now, scanInterval.Ticks);
        }
        return more;
    }

    // A next time further away than one interval means the clock was set back.
    public bool Due(long now, long interval)
    {
        lock (_gate)
        {
            return now >= _next || _next - now > interval;
        }
    }

    public void Close(long now, long interval)
    {
        lock (_gate)
        {
            _next = now + interval;
            _delay = 0;
            _skipped.Clear();
        }
    }

    public void Fail(long now, long first, long interval)
    {
        lock (_gate)
        {
            _delay =
                _delay > interval / 2
                    ? interval
                    : Math.Min(_delay == 0 ? first : _delay * 2, interval);
            _next = now + _delay;
        }
    }

    // A chain the rest of this scan passes over.
    public void Skip(string chain)
    {
        lock (_gate)
        {
            _skipped.Add(chain);
        }
    }

    public HashSet<string> Skipped()
    {
        lock (_gate)
        {
            return new HashSet<string>(_skipped, StringComparer.Ordinal);
        }
    }
}
