using System.Collections.Immutable;
using System.Runtime.ExceptionServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Tenancy;

namespace Tasselli.Auditing.EntityFrameworkCore;

/// <summary>Retention by checkpoint (AddTasselliAuditRetention).</summary>
public sealed class AuditRetentionOptions
{
    /// <summary>
    /// The retention keys that sign retirements (ES256 PEM, key ids and
    /// validity like checkpoint keys). Never a checkpoint key: the retention
    /// host must not hold the checkpoint signing key.
    /// </summary>
    public AuditCheckpointSigningOptions Signing { get; set; } = new();

    /// <summary>
    /// The retention period per retention class ("" for partitions without
    /// one). Only chains of a listed class are retired, through the newest
    /// checkpoint signed at least that long ago.
    /// </summary>
    public Dictionary<string, TimeSpan> Classes { get; set; } =
        new(StringComparer.Ordinal);

    /// <summary>
    /// The minimum retention per class that the attested retirement time and
    /// every verifier enforce; a class without a value uses its retention
    /// period. At most the retention period.
    /// </summary>
    public Dictionary<string, TimeSpan> MinimumRetention { get; set; } =
        new(StringComparer.Ordinal);

    /// <summary>
    /// Public keys of the checkpoint signer, trusted to verify the range
    /// before it is retired; the registered AuditVerificationKeys are added.
    /// </summary>
    public ImmutableArray<AuditPublicKey> CheckpointKeys { get; set; } = [];

    /// <summary>How long a run waits for the access sealer to seal its Audit.Retired event; 10 minutes by default.</summary>
    public TimeSpan AttestationTimeout { get; set; } = TimeSpan.FromMinutes(10);

    /// <summary>How often the wait looks for that seal; 2 seconds by default.</summary>
    public TimeSpan AttestationPollInterval { get; set; } =
        TimeSpan.FromSeconds(2);

    /// <summary>Seals (with their entries) deleted per transaction, 1 to 5000.</summary>
    public int DeleteBatchSize { get; set; } = 500;

    /// <summary>
    /// The interval of the hosted pass over every database; null (the default)
    /// runs none. Unlike RetireAsync, the pass goes on after a database that
    /// fails and logs the failure.
    /// </summary>
    public TimeSpan? PassInterval { get; set; }

    /// <summary>The minimum retention of each class, its retention period unless overridden.</summary>
    public ImmutableDictionary<string, TimeSpan> EffectiveMinimumRetention() =>
        Classes.ToImmutableDictionary(
            item => item.Key,
            item => MinimumRetention.GetValueOrDefault(item.Key, item.Value),
            StringComparer.Ordinal
        );

    /// <summary>
    /// True when no retention key shares a key id or a public key with the
    /// given checkpoint keys: a key never signs both.
    /// </summary>
    public bool IsSeparateFrom(IEnumerable<AuditPublicKey> checkpointKeys)
    {
        ArgumentNullException.ThrowIfNull(checkpointKeys);
        if (!PemAuditCheckpointSigner.IsValid(Signing))
        {
            return false;
        }
        AuditPublicKey[] known = [.. checkpointKeys];
        using var keys = new PemAuditCheckpointSigner(Signing);
        return !keys.PublicKeys.Any(retention =>
            known.Any(checkpoint =>
                checkpoint.KeyId == retention.KeyId
                || PemAuditCheckpointSigner.SameKey(
                    checkpoint.PublicKey,
                    retention.PublicKey
                )
            )
        );
    }

    public bool IsValid() =>
        PemAuditCheckpointSigner.IsValid(Signing)
        && Classes is { Count: > 0 }
        && MinimumRetention is not null
        && Classes.All(item =>
            (
                item.Key.Length == 0
                || AuditRetirements.IsRetentionClass(item.Key)
            )
            && item.Value > TimeSpan.Zero
        )
        && MinimumRetention.All(item =>
            Classes.TryGetValue(item.Key, out TimeSpan retention)
            && item.Value > TimeSpan.Zero
            && item.Value <= retention
        )
        && !CheckpointKeys.IsDefault
        && IsSeparateFrom(CheckpointKeys)
        && AttestationTimeout >= TimeSpan.FromSeconds(1)
        && AttestationPollInterval >= TimeSpan.FromMilliseconds(10)
        && AttestationPollInterval <= AttestationTimeout
        && DeleteBatchSize is >= 1 and <= 5000
        && (PassInterval is null || PassInterval >= TimeSpan.FromMinutes(1));
}

/// <summary>What a retention run did.</summary>
public sealed record AuditRetentionResult(
    int ChainsRetired,
    int ChainsRefused,
    long EntriesRetired
);

/// <summary>
/// Copies a range to write-once storage before it is retired; a failure
/// refuses the run. The copy holds personal data and needs its own end date.
/// </summary>
public interface IAuditRetirementArchive
{
    ValueTask ArchiveAsync(
        IAuditChainSource source,
        string chainId,
        long fromSequence,
        long toSequence,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Retires Records chains through signed checkpoints. A run first finishes
/// an interrupted retirement, then picks the newest checkpoint older than
/// the class's retention period, verifies the range up to it, records
/// Audit.Retired in the access chain, waits for the access sealer to seal
/// that event, signs the retirement with the retention key at the seal
/// time, stores and anchors it, and deletes the retired rows in batches.
/// Contexts are opened with the Retention role. The guard that refuses a
/// co-located checkpoint signer or sealer runs only under the generic host;
/// code that builds AuditRetention directly must keep signers and sealers
/// off that process.
/// </summary>
public sealed class AuditRetention : IDisposable
{
    /// <summary>Performer named by the Audit.Retired events.</summary>
    public const string Performer = "tasselli:audit-retention";

    private const int ChainPage = 200;

    private readonly AuditRetentionOptions _options;
    private readonly ImmutableDictionary<string, TimeSpan> _minimum;
    private readonly ITenantDatabaseRouter _router;
    private readonly IAuditChainSource? _access;
    private readonly IAuditInspectionRecorder[] _recorders;
    private readonly IAuditCheckpointAnchor[] _anchors;
    private readonly IAuditRetirementArchive? _archive;
    private readonly AuditRetentionSigner _signer;
    private readonly ImmutableArray<AuditPublicKey> _checkpointKeys;
    private readonly ImmutableArray<AuditPublicKey> _retentionKeys;
    private readonly TimeProvider _clock;
    private readonly ILogger _logger;
    private readonly AuditChainVerifier _verifier;

    public AuditRetention(
        IOptions<AuditRetentionOptions> options,
        ITenantDatabaseRouter router,
        IEnumerable<IAuditChainSource> sources,
        IEnumerable<IAuditInspectionRecorder> recorders,
        TimeProvider clock,
        ILogger<AuditRetention> logger,
        IEnumerable<IAuditCheckpointAnchor>? anchors = null,
        AuditVerificationKeys? keys = null,
        IAuditRetirementArchive? archive = null
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(router);
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(recorders);
        ArgumentNullException.ThrowIfNull(clock);
        ArgumentNullException.ThrowIfNull(logger);
        _options = options.Value;
        if (!_options.IsValid())
        {
            throw new ArgumentException(
                "Invalid audit retention configuration.",
                nameof(options)
            );
        }
        _minimum = _options.EffectiveMinimumRetention();
        _router = router;
        _access = sources.FirstOrDefault(source =>
            source.Stream == AuditStream.Access
        );
        _recorders = [.. recorders];
        _anchors = [.. anchors ?? []];
        _archive = archive;
        _signer = new AuditRetentionSigner(_options);
        _checkpointKeys =
        [
            .. _options
                .CheckpointKeys.Concat(keys?.Keys ?? [])
                .DistinctBy(key => key.KeyId, StringComparer.Ordinal),
        ];
        if (!_options.IsSeparateFrom(_checkpointKeys))
        {
            throw new ArgumentException(
                "A retention key shares its key id or public key with a checkpoint key.",
                nameof(options)
            );
        }
        _retentionKeys =
        [
            .. _signer
                .PublicKeys.Concat(keys?.RetentionKeys ?? [])
                .DistinctBy(key => key.KeyId, StringComparer.Ordinal),
        ];
        _clock = clock;
        _logger = logger;
        _verifier = new AuditChainVerifier([], clock);
    }

    /// <summary>Runs over every database of the router; a failing database stops the run.</summary>
    public async Task<AuditRetentionResult> RetireAsync(
        CancellationToken cancellationToken = default
    )
    {
        var total = new AuditRetentionResult(0, 0, 0);
        await foreach (
            TenantDatabase database in _router.AllAsync(cancellationToken)
        )
        {
            AuditRetentionResult result = await RetireDatabaseAsync(
                database,
                cancellationToken
            );
            total = new(
                total.ChainsRetired + result.ChainsRetired,
                total.ChainsRefused + result.ChainsRefused,
                total.EntriesRetired + result.EntriesRetired
            );
        }
        return total;
    }

    /// <summary>
    /// Retires every chain of a configured class in one database. A
    /// database whose context maps no audit tables is skipped; one that maps
    /// them without audit_retirements is refused.
    /// </summary>
    public async Task<AuditRetentionResult> RetireDatabaseAsync(
        TenantDatabase database,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        return await _router.RunAsync(
            database,
            DatabaseAsync,
            cancellationToken
        );
    }

    /// <summary>
    /// Retires one Records chain of that database; returns the retirement
    /// written by this run, or null when nothing was due or the run was
    /// refused (tasselli.audit.retirements_refused).
    /// </summary>
    public async Task<AuditRetirement?> RetireChainAsync(
        TenantDatabase database,
        string chainId,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(database);
        if (!BelongsTo(chainId, database))
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        return await _router.RunAsync(
            database,
            async (item, token) =>
                (await RetireAsync(Source(item), chainId, token)).Retired,
            cancellationToken
        );
    }

    public void Dispose() => _signer.Dispose();

    internal async Task<(
        AuditRetirement? Retired,
        bool Refused
    )> RetireAsync<TContext>(
        EfRecordsChainSource<TContext> source,
        string chainId,
        CancellationToken cancellationToken
    )
        where TContext : DbContext
    {
        if (
            await ((IAuditRetirementMapping)source).MapsRetirementsAsync(
                cancellationToken
            ) != true
        )
        {
            throw new InvalidOperationException(
                "Retention needs audit_retirements: apply ApplyTasselliAuditRetirements to the context."
            );
        }
        // 1. Resume: an interrupted retirement is finished first, and only
        // when its signature, its checkpoint and its attested time hold: a
        // row nobody signed never deletes anything.
        AuditRetirement? origin = await source.ReadOriginAsync(
            chainId,
            cancellationToken
        );
        if (
            origin is not null
            && await source.HasRetiredRowsAsync(
                chainId,
                origin.ThroughSequence,
                cancellationToken
            )
        )
        {
            AuditVerificationReport resumed = await _verifier.VerifySourceAsync(
                source,
                chainId,
                _checkpointKeys,
                new AuditVerificationOptions
                {
                    ToSequence = origin.ThroughSequence,
                    Origin = origin,
                    RetentionKeys = _retentionKeys,
                    MinimumRetention = _minimum,
                    AccessSource = _access,
                },
                cancellationToken
            );
            if (!resumed.IsValid)
            {
                return Refused(
                    chainId,
                    "the retirement to resume does not verify"
                );
            }
            // A run that stopped before anchoring left no receipt.
            if (origin.ExternalReceipt is null)
            {
                origin = await AnchorAsync(source, origin, cancellationToken);
            }
            await DeleteAsync(source, origin, cancellationToken);
        }
        if (
            AuditRetirements.RetentionClass(chainId) is not { } retentionClass
            || !_options.Classes.TryGetValue(
                retentionClass,
                out TimeSpan period
            )
        )
        {
            return (null, false);
        }
        TimeSpan minimum = _minimum[retentionClass];
        long through = origin?.ThroughSequence ?? 0;

        // 2. The newest checkpoint signed at least the retention period ago,
        // below the latest capture switch of every pattern: with that switch
        // retired the built-in policy would answer "enabled".
        long now = _clock.GetUtcNow().UtcTicks;
        long? keep = await source.ReadKeptSwitchAsync(
            chainId,
            now,
            cancellationToken
        );
        AuditCheckpoint? target = null;
        bool stopped = false;
        await foreach (
            AuditCheckpoint checkpoint in source.ReadCheckpointsAsync(
                chainId,
                cancellationToken
            )
        )
        {
            if (
                checkpoint.Sequence <= through
                || checkpoint.CreatedUtcTicks > now - period.Ticks
            )
            {
                continue;
            }
            if (checkpoint.Sequence >= keep)
            {
                stopped = true;
            }
            else if (target is null || checkpoint.Sequence > target.Sequence)
            {
                target = checkpoint;
            }
        }
        if (stopped && _logger.IsEnabled(LogLevel.Information))
        {
            _logger.LogInformation(
                "Audit retention of chain {ChainId} stops before sequence {Sequence}, which holds the latest capture switch of a pattern.",
                chainId,
                keep
            );
        }
        if (target is null)
        {
            return (null, false);
        }

        // 3. The range must verify with the trusted keys.
        AuditVerificationReport report = await _verifier.VerifySourceAsync(
            source,
            chainId,
            _checkpointKeys,
            new AuditVerificationOptions
            {
                ToSequence = target.Sequence,
                Origin = origin,
                RetentionKeys = _retentionKeys,
                MinimumRetention = _minimum,
                AccessSource = _access,
            },
            cancellationToken
        );
        if (!report.IsValid || report.LastSequence != target.Sequence)
        {
            return Refused(chainId, "the range does not verify");
        }

        // 4. The product's write-once copy, when it keeps one.
        if (_archive is not null)
        {
            await _archive.ArchiveAsync(
                source,
                chainId,
                through + 1,
                target.Sequence,
                cancellationToken
            );
        }

        // 5. Audit.Retired in Access:<partition>, under a known id.
        IAuditChainSource access = _access
            ?? throw new InvalidOperationException(
                "Retention needs the access chain (AddTasselliAccessChain)."
            );
        var eventId = Guid.CreateVersion7();
        var inspection = new AuditInspection(
            AuditInspection.Retired,
            chainId,
            through + 1,
            target.Sequence
        )
        {
            EventId = eventId,
            Format = AuditRetirements.Format,
            SubjectKey = Performer,
        };
        foreach (IAuditInspectionRecorder recorder in _recorders)
        {
            await recorder.RecordAsync(inspection, cancellationToken);
        }

        // 6. The access sealer's seal time attests the retirement time. On
        // a timeout or a time too early the event stays and documents the
        // refused attempt.
        AuditChainItem? sealedEvent = await WaitForSealAsync(
            access,
            eventId,
            cancellationToken
        );
        if (sealedEvent is null)
        {
            return Refused(
                chainId,
                "the Audit.Retired event was not sealed in time"
            );
        }
        long retiredAt = sealedEvent.Seal.SealedUtcTicks;
        if (target.CreatedUtcTicks > retiredAt - minimum.Ticks)
        {
            return Refused(
                chainId,
                "the sealed retirement time is earlier than the minimum retention allows"
            );
        }

        // 7. Sign, store once, anchor.
        AuditRetirement? signed = await _signer.SignAsync(
            new AuditRetirement(
                Guid.CreateVersion7(),
                chainId,
                target.Sequence,
                target.ChainHash,
                target.Id,
                target.CreatedUtcTicks,
                retiredAt,
                eventId,
                target.Sequence - through,
                "",
                "",
                ""
            ),
            cancellationToken
        );
        if (signed is null)
        {
            return Refused(
                chainId,
                "no retention key is valid at the sealed time"
            );
        }
        if (!AuditChainVerifier.Attests(sealedEvent, signed))
        {
            return Refused(
                chainId,
                "the sealed Audit.Retired event does not name this retirement"
            );
        }
        AuditRetirement stored = await source.AddRetirementAsync(
            signed,
            cancellationToken
        );
        // A row another run wrote may still lack its receipt.
        if (stored.ExternalReceipt is null)
        {
            stored = await AnchorAsync(source, stored, cancellationToken);
        }

        // 8. Delete in idempotent batches.
        await DeleteAsync(source, stored, cancellationToken);
        AuditMetrics.EntriesRetired.Add(stored.EntriesRetired);
        return (stored, false);
    }

    // The pass of the hosted service: a database that fails does not stop the
    // next one. A tenant database is logged here, with the error type and never
    // a message; the failure of the account database is thrown at the end.
    internal async Task RetireEachAsync(
        ILogger logger,
        CancellationToken cancellationToken
    )
    {
        ExceptionDispatchInfo? account = null;
        await foreach (
            TenantDatabase database in _router.AllAsync(cancellationToken)
        )
        {
            try
            {
                await RetireDatabaseAsync(database, cancellationToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                if (database.Index == _router.AccountDatabase.Index)
                {
                    account = ExceptionDispatchInfo.Capture(error);
                    continue;
                }
                logger.LogError(
                    "The audit retention pass of tenant database {Index} failed with {ErrorType}.",
                    database.Index,
                    error.GetType().Name
                );
            }
        }
        account?.Throw();
    }

    private async ValueTask<AuditRetentionResult> DatabaseAsync(
        TenantDatabase database,
        CancellationToken cancellationToken
    )
    {
        EfRecordsChainSource<DbContext> source = Source(database);
        if (!await source.MapsTablesAsync(cancellationToken))
        {
            return new(0, 0, 0);
        }
        int retired = 0;
        int refused = 0;
        long entries = 0;
        string after = "";
        while (true)
        {
            IReadOnlyList<string> chains = await source.ListSealedChainsAsync(
                after,
                ChainPage,
                cancellationToken
            );
            foreach (string chainId in chains)
            {
                if (!BelongsTo(chainId, database))
                {
                    if (
                        !AuditChains.TryParse(
                            chainId,
                            out AuditStream kind,
                            out _
                        )
                        || kind != AuditStream.Records
                    )
                    {
                        continue;
                    }
                    // Sealed here, yet its prefix names no retention class or
                    // another database (written before 0.32 refused both in
                    // a single-database host): it is never retired, so it
                    // must not be kept silently.
                    _logger.LogWarning(
                        "Audit retention cannot retire chain {ChainId} in database {DatabaseIndex}: its partition prefix names no retention class or another database.",
                        chainId,
                        database.Index
                    );
                    continue;
                }
                (AuditRetirement? done, bool wasRefused) = await RetireAsync(
                    source,
                    chainId,
                    cancellationToken
                );
                if (done is not null)
                {
                    retired++;
                    entries += done.EntriesRetired;
                }
                if (wasRefused)
                {
                    refused++;
                }
            }
            if (chains.Count < ChainPage)
            {
                return new(retired, refused, entries);
            }
            after = chains[^1];
        }
    }

    private EfRecordsChainSource<DbContext> Source(TenantDatabase database) =>
        new(cancellationToken =>
            _router.OpenAsync(
                database,
                TenantDatabaseAccess.Retention,
                cancellationToken
            )
        );

    // Seals, entries and pending rows up to the retirement, then the
    // checkpoints below it.
    private async Task DeleteAsync<TContext>(
        EfRecordsChainSource<TContext> source,
        AuditRetirement retirement,
        CancellationToken cancellationToken
    )
        where TContext : DbContext
    {
        while (
            await source.DeleteRetiredBatchAsync(
                retirement.ChainId,
                retirement.ThroughSequence,
                _options.DeleteBatchSize,
                cancellationToken
            ) > 0
        ) { }
        await source.DeleteRetiredCheckpointsAsync(
            retirement.ChainId,
            retirement.ThroughSequence,
            cancellationToken
        );
    }

    private async Task<AuditChainItem?> WaitForSealAsync(
        IAuditChainSource access,
        Guid eventId,
        CancellationToken cancellationToken
    )
    {
        long started = _clock.GetTimestamp();
        while (true)
        {
            if (
                await access.FindSealAsync(eventId, cancellationToken) is
                { } found
            )
            {
                return found;
            }
            if (_clock.GetElapsedTime(started) >= _options.AttestationTimeout)
            {
                return null;
            }
            await Task.Delay(
                _options.AttestationPollInterval,
                _clock,
                cancellationToken
            );
        }
    }

    private async Task<AuditRetirement> AnchorAsync<TContext>(
        EfRecordsChainSource<TContext> source,
        AuditRetirement retirement,
        CancellationToken cancellationToken
    )
        where TContext : DbContext
    {
        foreach (IAuditCheckpointAnchor anchor in _anchors)
        {
            try
            {
                string? receipt = await anchor.AnchorRetirementAsync(
                    retirement,
                    cancellationToken
                );
                if (receipt is not null)
                {
                    await source.SetRetirementReceiptAsync(
                        retirement.Id,
                        receipt,
                        cancellationToken
                    );
                    return retirement with { ExternalReceipt = receipt };
                }
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !cancellationToken.IsCancellationRequested
                )
            {
                // The retirement stands; a missing receipt only leaves its
                // time unattested in bundles.
                AuditMetrics.ObserverFailures.Add(1);
            }
        }
        return retirement;
    }

    private (AuditRetirement? Retired, bool Refused) Refused(
        string chainId,
        string reason
    )
    {
        AuditMetrics.RetirementsRefused.Add(1);
        _logger.LogWarning(
            "Audit retention refused chain {ChainId}: {Reason}.",
            chainId,
            reason
        );
        return (null, true);
    }

    // A prefixed partition belongs to the database its prefix names; an
    // unprefixed one to whichever database holds it.
    private static bool BelongsTo(string chainId, TenantDatabase database) =>
        AuditChains.TryParse(
            chainId,
            out AuditStream stream,
            out string partition
        )
        && stream == AuditStream.Records
        && (
            !AuditPartitions.IsPrefixed(partition)
            || AuditPartitions.TryParse(
                partition,
                out AuditCompanyPartition company
            )
                && company.Index == database.Index
        );
}

// Holds the retention keys; never registered as IAuditCheckpointSigner, so
// no checkpoint is ever signed with them and no manifest lists them as
// checkpoint keys.
internal sealed class AuditRetentionSigner(AuditRetentionOptions options)
    : IDisposable
{
    private readonly PemAuditCheckpointSigner _keys = new(options.Signing);

    public ImmutableArray<AuditPublicKey> PublicKeys => _keys.PublicKeys;

    public ImmutableDictionary<string, TimeSpan> MinimumRetention { get; } =
        options.EffectiveMinimumRetention();

    // Signs with the first key valid at the retirement time; null when none is.
    public async Task<AuditRetirement?> SignAsync(
        AuditRetirement retirement,
        CancellationToken cancellationToken
    )
    {
        if (
            _keys.SigningKeyId(
                new DateTimeOffset(retirement.RetiredUtcTicks, TimeSpan.Zero)
            )
            is not { } keyId
        )
        {
            return null;
        }
        byte[] signature = await _keys.SignAsync(
            keyId,
            AuditRetirements.Payload(retirement, keyId, _keys.Algorithm),
            cancellationToken
        );
        return retirement with
        {
            KeyId = keyId,
            Algorithm = _keys.Algorithm,
            Signature = AuditChainVerifier.Encode(signature),
        };
    }

    public void Dispose() => _keys.Dispose();
}

// The optional hosted pass (AuditRetentionOptions.PassInterval).
internal sealed class AuditRetentionService(
    AuditRetention retention,
    IOptions<AuditRetentionOptions> options,
    TimeProvider clock,
    ILogger<AuditRetentionService> logger
) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (options.Value.PassInterval is not { } interval)
        {
            return;
        }
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await retention.RetireEachAsync(logger, stoppingToken);
            }
            catch (Exception error)
                when (error is not OperationCanceledException
                    || !stoppingToken.IsCancellationRequested
                )
            {
                logger.LogError(error, "The audit retention pass failed.");
            }
            try
            {
                await Task.Delay(interval, clock, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }
}

// The retention host holds neither the checkpoint signing key nor a sealer
// (AT 8.2): with both it could sign checkpoints that make a shortened chain
// look whole. It needs only the access chain's source and recorder, to record
// Audit.Retired and read the seal another host writes.
internal sealed class AuditRetentionStartCheck(IServiceProvider services)
    : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        IServiceProviderIsService registered =
            services.GetRequiredService<IServiceProviderIsService>();
        if (
            registered.IsService(typeof(IAuditCheckpointSigner))
            || registered.IsService(typeof(AuditSealingTarget))
            || registered.IsService(typeof(AuditSealer))
            || registered.IsService(typeof(AuditTenantSealer))
        )
        {
            throw new InvalidOperationException(
                "AddTasselliAuditRetention runs on a host without a checkpoint signer or sealer: remove AddTasselliAuditSealer, AddTasselliAuditTenantSealer and AddTasselliAccessChain, and call AddTasselliAccessChainRecorder."
            );
        }
        if (
            !services
                .GetServices<IAuditChainSource>()
                .Any(source => source.Stream == AuditStream.Access)
            || !services.GetServices<IAuditInspectionRecorder>().Any()
        )
        {
            throw new InvalidOperationException(
                "AddTasselliAuditRetention needs the access chain source and recorder: call AddTasselliAccessChainRecorder."
            );
        }
        // Builds the service now, so a retention key shared with a
        // checkpoint key stops the host.
        services.GetRequiredService<AuditRetention>();
        return Task.CompletedTask;
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;
}

// Warns at start when retention keys are configured but the audit context
// does not map audit_retirements: retired chains would not verify there.
internal sealed class AuditRetirementMappingCheck(
    IServiceProvider services,
    ILogger<AuditRetirementMappingCheck> logger
) : IHostedLifecycleService
{
    public async Task StartingAsync(CancellationToken cancellationToken)
    {
        bool retention =
            services
                .GetRequiredService<IServiceProviderIsService>()
                .IsService(typeof(AuditRetention))
            || services.GetService<AuditVerificationKeys>()
                is { RetentionKeys.IsEmpty: false };
        if (retention && await MapsAsync(cancellationToken) == false)
        {
            logger.LogWarning(
                "Audit retention keys are configured but the audit context does not map audit_retirements; apply ApplyTasselliAuditRetirements or retired chains will not verify."
            );
        }
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    // Null when no context that maps the audit tables is reachable.
    private async Task<bool?> MapsAsync(CancellationToken cancellationToken)
    {
        foreach (
            IAuditRetirementMapping source in services
                .GetServices<IAuditChainSource>()
                .OfType<IAuditRetirementMapping>()
        )
        {
            try
            {
                if (
                    await source.MapsRetirementsAsync(cancellationToken) is
                    { } maps
                )
                {
                    return maps;
                }
            }
            catch (InvalidOperationException)
            {
                // No context factory: contexts come from the router.
            }
        }
        if (services.GetService<ITenantDatabaseRouter>() is not { } router)
        {
            return null;
        }
        await foreach (
            TenantDatabase database in router.AllAsync(cancellationToken)
        )
        {
            await using DbContext context = await router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            );
            return EfRecordsChainSource<DbContext>.MapsRetirements(
                context.Model
            );
        }
        return null;
    }
}
