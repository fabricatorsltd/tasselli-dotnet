using System.Data.Common;
using System.Globalization;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>Options of AuditTenantSealer.</summary>
public sealed class AuditTenantSealerOptions
{
    /// <summary>
    /// Required: the host states that no node writes unprefixed partitions
    /// any more, so a chain without the s{Index}. prefix is a legacy chain to
    /// seal and close. The host refuses to start while it is false.
    /// </summary>
    public bool PrefixedPartitionsOnly { get; set; }

    /// <summary>Databases sealed at the same time; 1 to 256, default 4.</summary>
    public int Parallelism { get; set; } = 4;

    /// <summary>Interval of a database whose last pass sealed entries, or after a work hint; default 2 seconds.</summary>
    public TimeSpan PollInterval { get; set; } = TimeSpan.FromSeconds(2);

    /// <summary>Ceiling of the doubling interval of a database without entries to seal; default 60 seconds. The registered sealing targets double up to 5 seconds, or to this interval when it is shorter.</summary>
    public TimeSpan IdleInterval { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>How often a database is scanned for idle chains due a checkpoint and legacy chains to close; default 5 minutes.</summary>
    public TimeSpan CheckpointScanInterval { get; set; } =
        TimeSpan.FromMinutes(5);

    public int BatchSize { get; set; } = 500;

    public TimeSpan LeaseDuration { get; set; } = TimeSpan.FromSeconds(30);

    public long CheckpointEvery { get; set; } = 10_000;

    public TimeSpan CheckpointInterval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Orphan check and pending cleanup cadence.</summary>
    public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromDays(1);

    /// <summary>An entry older than this with neither seal nor pending row is an orphan.</summary>
    public TimeSpan OrphanAge { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How far back the orphan check looks.</summary>
    public TimeSpan OrphanWindow { get; set; } = TimeSpan.FromDays(7);

    /// <summary>Chains sealed per pass.</summary>
    public int ChainsPerPass { get; set; } = 100;

    /// <summary>PEM keys for the default signer; unused when the host registers an IAuditCheckpointSigner.</summary>
    public AuditCheckpointSigningOptions Signing { get; set; } = new();

    public bool IsValid() =>
        Settings().IsValid()
        && Parallelism is >= 1 and <= 256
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

/// <summary>
/// Seals the Records chains of every database of the tenant database router,
/// each through the Sealer role: pending chains oldest first, then idle
/// chains due a checkpoint and the maintenance, staggered by index. A chain
/// whose s{Index}. prefix names another database is never sealed there; an
/// unprefixed legacy chain is sealed, then closed with an anchored final
/// checkpoint. It also seals the registered sealing targets, such as the
/// access chain.
/// </summary>
public sealed class AuditTenantSealer : BackgroundService
{
    internal const string RequiresPrefixedPartitions =
        "Set AuditTenantSealerOptions.PrefixedPartitionsOnly once no node writes unprefixed partitions: the tenant sealer closes unprefixed chains.";

    private readonly Lock _gate = new();
    private readonly Dictionary<short, DatabaseState> _databases = [];
    private readonly ITenantDatabaseRouter _router;
    private readonly AuditSealingTarget[] _targets;
    private readonly SealingTurns[] _turns;
    private readonly IAuditMaintenance[] _maintenance;
    private readonly AuditTenantSealerOptions _options;
    private readonly TimeProvider _clock;
    private readonly ILogger<AuditTenantSealer> _logger;
    private readonly AuditChainSealer _sealer;
    private readonly ChainFailureLog _failures;
    private readonly long _started;
    private readonly bool _anchored;

    /// <summary>Unique per sealer instance; the lease owner.</summary>
    public string Owner { get; } =
        Environment.MachineName[..Math.Min(64, Environment.MachineName.Length)]
        + ":"
        + Guid.NewGuid().ToString("N");

    internal TenantDatabasePasses Passes { get; }

    internal OldestPendingAge Ages { get; }

    public AuditTenantSealer(
        ITenantDatabaseRouter router,
        IEnumerable<AuditSealingTarget> targets,
        IEnumerable<IAuditMaintenance> maintenance,
        IOptions<AuditTenantSealerOptions> options,
        IAuditCheckpointSigner signer,
        IEnumerable<IAuditCheckpointAnchor> anchors,
        TimeProvider clock,
        ILogger<AuditTenantSealer> logger,
        AuditVerificationKeys? keys = null
    )
    {
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(targets);
        ArgumentNullException.ThrowIfNull(maintenance);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(logger);
        IAuditCheckpointAnchor[] kept = [.. anchors];
        _anchored = kept.Length > 0;
        _router = router;
        _targets = [.. targets];
        _turns = [.. _targets.Select(_ => new SealingTurns())];
        _maintenance = [.. maintenance];
        _options = options.Value;
        if (!_options.PrefixedPartitionsOnly)
        {
            throw new ArgumentException(
                RequiresPrefixedPartitions,
                nameof(options)
            );
        }
        _clock = clock;
        _logger = logger;
        _sealer = new AuditChainSealer(
            _options.Settings(),
            signer,
            kept,
            clock,
            keys?.Keys
        );
        _failures = new ChainFailureLog(
            logger,
            clock,
            _options.CheckpointScanInterval
        );
        _started = clock.GetUtcNow().UtcTicks;
        Ages = new OldestPendingAge(clock, _options.IdleInterval);
        Passes = new TenantDatabasePasses(
            router,
            new TenantDatabasePassesOptions
            {
                Parallelism = _options.Parallelism,
                MinimumInterval = _options.PollInterval,
                IdleInterval = _options.IdleInterval,
            },
            PassAsync,
            logger,
            clock
        );
    }

    /// <summary>
    /// One pass over a database, for hosts with their own scheduler: seals
    /// its pending chains and, every CheckpointScanInterval, checkpoints its
    /// idle chains, one page per call, and closes its legacy chains. Returns
    /// the entries sealed.
    /// </summary>
    public async Task<long> SealDatabaseAsync(
        TenantDatabase database,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        (long count, _, ExceptionDispatchInfo? failure) =
            await _router.RunAsync(
                database,
                SealAndScanAsync,
                cancellationToken
            );
        failure?.Throw();
        return count;
    }

    /// <summary>
    /// Reports the orphaned entries of a database and removes its pending
    /// rows that match no entry: the count runs as Application, the cleanup
    /// as Sealer.
    /// </summary>
    public async Task MaintainDatabaseAsync(
        TenantDatabase database,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        await _router.RunAsync(database, MaintainAsync, cancellationToken);
    }

    /// <summary>Re-inserts pending rows for the orphaned entries of a database as Application; returns how many.</summary>
    public async Task<long> RequeueOrphansAsync(
        TenantDatabase database,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        return await _router.RunAsync(
            database,
            async (item, token) =>
                await Maintenance(item).RequeueOrphansAsync(token),
            cancellationToken
        );
    }

    /// <summary>Seals every chain with pending entries of the registered sealing targets, such as the access chain; returns entries sealed.</summary>
    public async Task<long> SealTargetsAsync(
        CancellationToken cancellationToken = default
    ) => (await SealTargetsPassAsync(null, cancellationToken)).Sealed;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using OldestPendingAge ages = Ages;
        SealingTargets.LogAnchors(_logger, _anchored);
        Task targets =
            _targets.Length == 0 && _maintenance.Length == 0
                ? Task.CompletedTask
                : RunTargetsAsync(stoppingToken);
        await Task.WhenAll(Passes.RunAsync(stoppingToken), targets);
    }

    // More: another page of the checkpoint scan follows. Failure: the first
    // one of a chain or of the scan, for the caller to throw; a database that
    // does not answer throws at once.
    private async ValueTask<(
        long Sealed,
        bool More,
        ExceptionDispatchInfo? Failure
    )> SealAndScanAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        DatabaseState state = State(database);
        EfRecordsChainSource<DbContext> source = Source(
            database,
            TenantDatabaseAccess.Sealer
        );
        if (!await MapsTablesAsync(database, state, source, cancellationToken))
        {
            return (0, false, null);
        }
        short index = database.Index;
        PendingPass pending = await SealingTargets.SealAsync(
            source,
            state.Turns.Pending,
            Ages,
            index,
            _options.ChainsPerPass,
            limit =>
                ListPendingAsync(
                    state,
                    source,
                    index,
                    limit,
                    cancellationToken
                ),
            async chain =>
            {
                long count = await _sealer.SealAsync(
                    source,
                    chain,
                    Owner,
                    index,
                    cancellationToken
                );
                if (
                    AuditChainClosing.Classify(chain, index)
                    == ChainPlace.Legacy
                )
                {
                    state.LegacyOpen = true;
                }
                return count;
            },
            _failures,
            cancellationToken
        );
        ExceptionDispatchInfo? failure = pending.Failure;
        if (!pending.Reachable)
        {
            failure?.Throw();
        }
        bool more = false;
        try
        {
            more = await state.Scan.RunAsync(
                () => ScanAsync(database, state, source, cancellationToken),
                _options.PollInterval,
                _options.CheckpointScanInterval,
                _clock,
                cancellationToken
            );
        }
        catch (Exception error)
            when (!cancellationToken.IsCancellationRequested)
        {
            failure ??= ExceptionDispatchInfo.Capture(error);
        }
        return (pending.Sealed, more, failure);
    }

    // The pending chains to seal in this database. The foreign and the closed
    // ones are counted once per scan interval and left out.
    private async Task<(
        IReadOnlyList<AuditPendingChain> Chains,
        bool Complete
    )> ListPendingAsync(
        DatabaseState state,
        EfRecordsChainSource<DbContext> source,
        short index,
        int limit,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyList<AuditPendingChain> listed = await source.ListPendingAsync(
            limit,
            state.Excluded(Now(), _options.CheckpointScanInterval.Ticks),
            cancellationToken
        );
        var chains = new List<AuditPendingChain>(listed.Count);
        foreach (AuditPendingChain item in listed)
        {
            string chain = item.ChainId;
            ChainPlace place = AuditChainClosing.Classify(chain, index);
            if (place == ChainPlace.Foreign)
            {
                state.Exclude(chain);
                AuditMetrics.ForeignChains.Add(1, Tag(index));
                _logger.LogWarning(
                    "Audit chain {ChainId} has pending entries in tenant database {Index} but does not name it; it is not sealed there.",
                    chain,
                    index
                );
            }
            else if (
                place == ChainPlace.Legacy
                && await IsClosedAsync(source, chain, cancellationToken)
            )
            {
                state.Exclude(chain);
                AuditMetrics.ClosedChainPending.Add(1, Tag(index));
                _logger.LogWarning(
                    "Closed audit chain {ChainId} in tenant database {Index} has pending entries; they are not sealed.",
                    chain,
                    index
                );
            }
            else
            {
                chains.Add(item);
            }
        }
        return (chains, listed.Count < limit);
    }

    // A legacy chain whose head cannot be read counts as open: sealing it then
    // fails alone, and the other chains of the database go on.
    private static async Task<bool> IsClosedAsync(
        EfRecordsChainSource<DbContext> source,
        string chain,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await source.IsClosedAsync(chain, cancellationToken);
        }
        catch (Exception) when (!cancellationToken.IsCancellationRequested)
        {
            if (!await SealingTargets.AnswersAsync(source, cancellationToken))
            {
                throw;
            }
            return false;
        }
    }

    // One page of the scan; after the last one, the legacy chains are closed,
    // also when a chain of the scan failed.
    private async Task<bool> ScanAsync(
        TenantDatabase database,
        DatabaseState state,
        EfRecordsChainSource<DbContext> source,
        CancellationToken cancellationToken
    )
    {
        (bool more, ExceptionDispatchInfo? failure) =
            await SealingTargets.ScanAsync(
                source,
                _sealer,
                database.Index,
                _options.ChainsPerPass,
                state.Scan,
                state.Turns.Idle,
                chain =>
                    AuditChainClosing.Classify(chain, database.Index)
                    == ChainPlace.Own,
                _failures,
                cancellationToken
            );
        if (!more && state.LegacyOpen)
        {
            (state.LegacyOpen, ExceptionDispatchInfo? unclosed) =
                await CloseLegacyChainsAsync(
                    database,
                    state.Closing,
                    source,
                    cancellationToken
                );
            failure ??= unclosed;
        }
        failure?.Throw();
        return more;
    }

    // False when the database maps no audit tables.
    private async ValueTask<bool> MaintainAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        bool maps = await MapsTablesAsync(
            database,
            State(database),
            Source(database, TenantDatabaseAccess.Sealer),
            cancellationToken
        );
        if (maps)
        {
            await Maintenance(database).MaintainAsync(cancellationToken);
        }
        return maps;
    }

    private Task<(long Sealed, bool Work)> SealTargetsPassAsync(
        CheckpointScanGate[]? scans,
        CancellationToken cancellationToken
    ) =>
        SealingTargets.PassAsync(
            _targets,
            _sealer,
            Owner,
            _options.ChainsPerPass,
            _turns,
            Ages,
            scans,
            _options.PollInterval,
            _options.CheckpointScanInterval,
            _clock,
            _failures,
            cancellationToken
        );

    private static KeyValuePair<string, object?> Tag(short index) =>
        new("tasselli.database", index);

    // Found work only when entries were sealed or another scan page follows:
    // the passes rerun such a database at once, behind those already due, so
    // a last page, a skipped chain or maintenance must not count, or a
    // database would be passed without pause.
    private async ValueTask<bool> PassAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        (long sealedEntries, bool more, ExceptionDispatchInfo? failure) =
            await SealAndScanAsync(database, cancellationToken);
        if (State(database).TakeMaintenance(Now(), _options))
        {
            try
            {
                await MaintainAsync(database, cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                _logger.LogError(
                    "Audit maintenance of tenant database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        failure?.Throw();
        return sealedEntries > 0 || more;
    }

    // Closes the open legacy chains of a database, those that failed the last
    // time after the others; open while one stays open.
    private async Task<(
        bool Open,
        ExceptionDispatchInfo? Failure
    )> CloseLegacyChainsAsync(
        TenantDatabase database,
        ChainTurns turns,
        EfRecordsChainSource<DbContext> source,
        CancellationToken cancellationToken
    )
    {
        bool open = false;
        int failures = 0;
        ExceptionDispatchInfo? failure = null;
        List<string> last = [];
        string after = "";
        IReadOnlyList<string> page;
        do
        {
            page = await source.ListOpenHeadsAsync(
                after,
                500,
                cancellationToken
            );
            (List<string> due, List<string> late) = turns.Split(
                [
                    .. page.Where(chain =>
                        AuditChainClosing.Classify(chain, database.Index)
                        == ChainPlace.Legacy
                    ),
                ],
                complete: false
            );
            last.AddRange(late);
            if (!await CloseAllAsync(due))
            {
                return (true, failure);
            }
            after = page.Count == 0 ? "" : page[^1];
        } while (page.Count == 500);
        await CloseAllAsync(last);
        return (open, failure);

        // False when the failures in a row point to more than one chain.
        async Task<bool> CloseAllAsync(List<string> chains)
        {
            foreach (string chain in chains)
            {
                try
                {
                    open |= !await CloseAsync(
                        database,
                        source,
                        chain,
                        cancellationToken
                    );
                    turns.Set(chain, late: false);
                    failures = 0;
                }
                catch (Exception error)
                    when (!cancellationToken.IsCancellationRequested)
                {
                    open = true;
                    failure ??= ExceptionDispatchInfo.Capture(error);
                    turns.Set(chain, late: true);
                    _failures.Add(turns, database.Index, chain, error);
                    if (++failures == SealingTargets.MostFailures)
                    {
                        return false;
                    }
                }
            }
            return true;
        }
    }

    // Under the lease: no pending entry left, quiet for OrphanAge (an old
    // node or a requeue may still add one), a final checkpoint that covers
    // the head and carries its receipt when anchors are registered, then the
    // head is closed for good. False while the chain stays open.
    private async Task<bool> CloseAsync(
        TenantDatabase database,
        EfRecordsChainSource<DbContext> source,
        string chain,
        CancellationToken cancellationToken
    )
    {
        long now = Now();
        AuditChainHead? lease = await source.TryLeaseAsync(
            chain,
            Owner,
            now,
            now + _options.LeaseDuration.Ticks,
            cancellationToken
        );
        if (lease is null)
        {
            return false;
        }
        bool closed = false;
        try
        {
            if (
                (
                    await source.ReadPendingAsync(chain, 1, cancellationToken)
                ).Count > 0
                || await source.HeadSealedUtcTicksAsync(
                    lease,
                    cancellationToken
                )
                    is { } sealedAt
                    && now - sealedAt < _options.OrphanAge.Ticks
            )
            {
                return false;
            }
            if (lease.Sequence == 0)
            {
                // A head at genesis has nothing to sign: it is left open and
                // not scanned again until an entry is sealed into it.
                return true;
            }
            AuditCheckpoint? final = await _sealer.FinalCheckpointAsync(
                source,
                chain,
                database.Index,
                cancellationToken
            );
            if (
                final is null
                || final.Sequence != lease.Sequence
                || _sealer.Anchored && final.ExternalReceipt is null
            )
            {
                return false;
            }
            closed = await source.CloseAsync(
                lease,
                Owner,
                AuditChainClosing.OwnerFor(database.Index),
                cancellationToken
            );
            if (closed)
            {
                AuditMetrics.ChainsClosed.Add(1, Tag(database.Index));
                if (_logger.IsEnabled(LogLevel.Information))
                {
                    _logger.LogInformation(
                        "Closed legacy audit chain {ChainId} in tenant database {Index} at sequence {Sequence} with checkpoint {CheckpointId}.",
                        chain,
                        database.Index,
                        lease.Sequence,
                        final.Id
                    );
                }
            }
            return closed;
        }
        finally
        {
            if (!closed)
            {
                await source.ReleaseAsync(chain, Owner, CancellationToken.None);
            }
        }
    }

    private async Task RunTargetsAsync(CancellationToken stoppingToken)
    {
        CheckpointScanGate[] scans =
        [
            .. _targets.Select(_ => new CheckpointScanGate()),
        ];
        // No hint reports an entry of a target, so its ceiling is lower than
        // that of a database.
        var idleInterval = TimeSpan.FromTicks(
            Math.Clamp(
                AuditSealerOptions.DefaultIdleInterval.Ticks,
                _options.PollInterval.Ticks,
                _options.IdleInterval.Ticks
            )
        );
        await SealingTargets.RunAsync(
            () => SealTargetsPassAsync(scans, stoppingToken),
            () => SealingTargets.MaintainAsync(_maintenance, stoppingToken),
            _options.PollInterval,
            idleInterval,
            _options.OrphanAge,
            _options.MaintenanceInterval,
            _clock,
            _logger,
            stoppingToken
        );
    }

    private async Task<bool> MapsTablesAsync(
        TenantDatabase database,
        DatabaseState state,
        EfRecordsChainSource<DbContext> source,
        CancellationToken cancellationToken
    )
    {
        if (state.MapsTables is { } known)
        {
            return known;
        }
        bool maps = await source.MapsTablesAsync(cancellationToken);
        state.MapsTables = maps;
        if (!maps)
        {
            _logger.LogWarning(
                "Tenant database {Index} maps no audit tables; the audit sealer skips it.",
                database.Index
            );
        }
        return maps;
    }

    private EfRecordsChainSource<DbContext> Source(
        TenantDatabase database,
        TenantDatabaseAccess access
    ) =>
        new(cancellationToken =>
            _router.OpenAsync(database, access, cancellationToken)
        );

    private AuditRecordsMaintenance Maintenance(TenantDatabase database) =>
        new(
            cancellationToken =>
                _router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Application,
                    cancellationToken
                ),
            cancellationToken =>
                _router.OpenAsync(
                    database,
                    TenantDatabaseAccess.Sealer,
                    cancellationToken
                ),
            _options.OrphanAge,
            _options.OrphanWindow,
            _clock,
            _logger
        );

    private DatabaseState State(TenantDatabase database)
    {
        lock (_gate)
        {
            if (
                !_databases.TryGetValue(
                    database.Index,
                    out DatabaseState? state
                )
            )
            {
                // Staggered by index, so the databases' maintenance does not
                // run in the same pass on every node.
                state = new DatabaseState(
                    _started
                        + _options.OrphanAge.Ticks
                        + _options.MaintenanceInterval.Ticks
                            / 64
                            * (database.Index % 64)
                );
                _databases[database.Index] = state;
            }
            return state;
        }
    }

    private long Now() => _clock.GetUtcNow().UtcTicks;

    private sealed class DatabaseState(long nextMaintenance)
    {
        private readonly Lock _gate = new();
        private readonly HashSet<string> _excluded = new(
            StringComparer.Ordinal
        );
        private readonly CheckpointScanGate _exclusions = new();
        private long _nextMaintenance = nextMaintenance;

        public CheckpointScanGate Scan { get; } = new();

        public SealingTurns Turns { get; } = new();

        // Of the legacy chains to close.
        public ChainTurns Closing { get; } = new();

        public bool? MapsTables { get; set; }

        // Until a scan finds no open legacy chain; a sealed legacy chain
        // sets it again.
        public bool LegacyOpen { get; set; } = true;

        // Cleared once per scan interval, whatever the scan does, so foreign
        // and closed chains are counted again.
        public string[] Excluded(long now, long interval)
        {
            lock (_gate)
            {
                if (_exclusions.Due(now, interval))
                {
                    _exclusions.Close(now, interval);
                    _excluded.Clear();
                }
                return [.. _excluded];
            }
        }

        public void Exclude(string chain)
        {
            lock (_gate)
            {
                _excluded.Add(chain);
            }
        }

        public bool TakeMaintenance(long now, AuditTenantSealerOptions options)
        {
            lock (_gate)
            {
                if (now < _nextMaintenance)
                {
                    return false;
                }
                _nextMaintenance = now + options.MaintenanceInterval.Ticks;
                return true;
            }
        }
    }
}

internal enum ChainPlace
{
    Own,
    Legacy,
    Foreign,
}

internal static class AuditChainClosing
{
    // The closed owner records the database the chain was closed in.
    public static string OwnerFor(short index) =>
        AuditChainSealer.ClosedOwner
        + ":s"
        + index.ToString(CultureInfo.InvariantCulture);

    // Where a Records chain belongs from database index: a partition of the
    // AuditPartitions grammar names this database (Own) or another
    // (Foreign); a chain without the prefix is a legacy chain. A prefixed
    // partition outside the grammar, which no writer accepts, or an id that
    // is not a Records chain, is Foreign: never sealed.
    public static ChainPlace Classify(string chainId, short index)
    {
        if (
            !AuditChains.TryParse(
                chainId,
                out AuditStream stream,
                out string partition
            )
            || stream != AuditStream.Records
        )
        {
            return ChainPlace.Foreign;
        }
        if (!AuditPartitions.IsPrefixed(partition))
        {
            return ChainPlace.Legacy;
        }
        return
            AuditPartitions.TryParse(partition, out AuditCompanyPartition named)
            && named.Index == index
            ? ChainPlace.Own
            : ChainPlace.Foreign;
    }
}

// Attached to TContext's options, it resolves the work hint interceptor at
// the first save: a router that needs IDbContextFactory of TContext
// would otherwise be resolved while its own context options are built.
internal sealed class AuditWorkHintForwarder(IServiceProvider services)
    : SaveChangesInterceptor,
        IDbTransactionInterceptor
{
    private readonly Lazy<
        TenantDatabaseWorkHintInterceptor<AuditPendingRecord>
    > _inner = new(
        () =>
            services.GetRequiredService<
                TenantDatabaseWorkHintInterceptor<AuditPendingRecord>
            >(),
        // A failed resolution is retried at the next save, not cached.
        LazyThreadSafetyMode.PublicationOnly
    );

    public override InterceptionResult<int> SavingChanges(
        DbContextEventData eventData,
        InterceptionResult<int> result
    ) => _inner.Value.SavingChanges(eventData, result);

    public override ValueTask<InterceptionResult<int>> SavingChangesAsync(
        DbContextEventData eventData,
        InterceptionResult<int> result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavingChangesAsync(eventData, result, cancellationToken);

    public override int SavedChanges(
        SaveChangesCompletedEventData eventData,
        int result
    ) => _inner.Value.SavedChanges(eventData, result);

    public override ValueTask<int> SavedChangesAsync(
        SaveChangesCompletedEventData eventData,
        int result,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SavedChangesAsync(eventData, result, cancellationToken);

    public override void SaveChangesFailed(DbContextErrorEventData eventData) =>
        _inner.Value.SaveChangesFailed(eventData);

    public override Task SaveChangesFailedAsync(
        DbContextErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) => _inner.Value.SaveChangesFailedAsync(eventData, cancellationToken);

    public void TransactionCommitted(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionCommitted(transaction, eventData);

    public Task TransactionCommittedAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionCommittedAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionRolledBack(
        DbTransaction transaction,
        TransactionEndEventData eventData
    ) => _inner.Value.TransactionRolledBack(transaction, eventData);

    public Task TransactionRolledBackAsync(
        DbTransaction transaction,
        TransactionEndEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionRolledBackAsync(
            transaction,
            eventData,
            cancellationToken
        );

    public void TransactionFailed(
        DbTransaction transaction,
        TransactionErrorEventData eventData
    ) => _inner.Value.TransactionFailed(transaction, eventData);

    public Task TransactionFailedAsync(
        DbTransaction transaction,
        TransactionErrorEventData eventData,
        CancellationToken cancellationToken = default
    ) =>
        _inner.Value.TransactionFailedAsync(
            transaction,
            eventData,
            cancellationToken
        );
}
