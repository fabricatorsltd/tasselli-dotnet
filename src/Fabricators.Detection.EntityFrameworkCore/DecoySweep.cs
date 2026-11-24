using System.Security.Cryptography;
using Fabricators.Application.Security.Detection;
using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Detection.Drill;
using Fabricators.Detection.Registry;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.EntityFrameworkCore;

// The identity databases the sweep reads: one shared database, or the
// tenant databases of IDetectionDatabaseCatalog.
internal interface IIdentityDatabases
{
    IAsyncEnumerable<string> TenantKeysAsync(
        CancellationToken cancellationToken
    );

    ValueTask<DbContext> CreateAsync(
        string tenantKey,
        CancellationToken cancellationToken
    );

    // Throws when the databases cannot be opened; called at host start.
    void Validate();
}

// One identity database for every tenant (the usual shape).
internal sealed class SharedIdentityDatabases<TIdentity>(
    IServiceProvider services
) : IIdentityDatabases
    where TIdentity : DbContext
{
    public async IAsyncEnumerable<string> TenantKeysAsync(
        [System.Runtime.CompilerServices.EnumeratorCancellation]
            CancellationToken cancellationToken
    )
    {
        await Task.CompletedTask;
        yield return "";
    }

    public void Validate()
    {
        if (services.GetService<IDbContextFactory<TIdentity>>() is null)
        {
            throw new InvalidOperationException(
                "The decoy sweep needs an IDbContextFactory<"
                    + typeof(TIdentity).Name
                    + ">; register it with AddDbContextFactory, or call AddFoundationDetectionDatabases for database-per-tenant identity."
            );
        }
    }

    public async ValueTask<DbContext> CreateAsync(
        string tenantKey,
        CancellationToken cancellationToken
    ) =>
        await services
            .GetRequiredService<IDbContextFactory<TIdentity>>()
            .CreateDbContextAsync(cancellationToken);
}

// Database per tenant.
internal sealed class CatalogIdentityDatabases(
    IDetectionDatabaseCatalog catalog
) : IIdentityDatabases
{
    public IAsyncEnumerable<string> TenantKeysAsync(
        CancellationToken cancellationToken
    ) => catalog.TenantKeysAsync(cancellationToken);

    public ValueTask<DbContext> CreateAsync(
        string tenantKey,
        CancellationToken cancellationToken
    ) => catalog.CreateIdentityContextAsync(tenantKey, cancellationToken);

    public void Validate() { }
}

// Recovers decoy password attempts whose signal never reached the database
// (design 7.2 step 4). The durable trace is the PasswordRejected (and
// LoginBlocked) row of authentication_audit; other codes, such as the
// PasswordSet row that provisions a decoy or the session pair of the
// backstop, are never attempts. Every pass reads, per tenant database, the
// decoy account keys of the current snapshot in chunks of 1,000 and the
// rows between the high-water mark and a settle delay behind now, so a
// signal still in the flush queue is not mistaken for a lost one. A row is
// matched to a signal by the subject tag of the row's bucket (and of the
// neighbouring bucket within 5 seconds of a boundary), then by the signal's
// unsealed time; a recovered signal is decoy.login.attempt, High, and
// counts as a match for later rows within 5 seconds. The high-water mark is
// per node and per tenant database and lives in memory: a restart scans one
// signal retention again, and matching makes that idempotent. Nodes may
// recover the same lost row in the same instant (a rare duplicate signal
// that deduplication collapses into one alert); the start of each node's
// loop is jittered to make that unlikely.
internal sealed class DecoySweep<TContext>(
    IIdentityDatabases identities,
    Func<DecoySnapshot> snapshot,
    IDetectionCrypto crypto,
    ISignalPlaintextCodec codec,
    ISecuritySignalWriter writer,
    IDbContextFactory<TContext> detection,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    ILogger<DecoySweep<TContext>> logger,
    DrillPresence? drill = null
) : BackgroundService
    where TContext : DbContext
{
    internal static readonly TimeSpan Interval = TimeSpan.FromMinutes(5);

    // Rows younger than this are left to the live path.
    internal static readonly TimeSpan Settle = TimeSpan.FromMinutes(1);

    // A signal and its audit row are the same attempt within this distance.
    internal static readonly TimeSpan MatchWindow = TimeSpan.FromSeconds(5);

    // Account keys per audit query, and rows per audit page.
    internal const int ChunkSize = 1_000;

    // Audit rows whose tags go into one signal query (at most two tags
    // each), so a Contains list stays at 500 values.
    private const int RowGroup = 250;

    // The only code that is a decoy attempt: LoginBlocked is also written by
    // paths that have their own rules (and only matters under option B).
    private const string EventCode = "Authentication.PasswordRejected";

    private static readonly HashSet<string> PasswordRules =
    [
        SecurityRules.DecoyLoginAttempt,
        SecurityRules.DecoyLoginVerified,
    ];

    /// <summary>The longest one tenant database may take in a pass.</summary>
    internal TimeSpan TenantTimeout { get; init; } = TimeSpan.FromMinutes(2);

    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, long> _highWater = new(
        StringComparer.Ordinal
    );

    public override Task StartAsync(CancellationToken cancellationToken)
    {
        identities.Validate();
        return base.StartAsync(cancellationToken);
    }

    public override void Dispose()
    {
        _gate.Dispose();
        base.Dispose();
    }

    /// <summary>Sweeps every tenant database once and returns the signals recovered.</summary>
    internal async Task<int> RunOnceAsync(
        CancellationToken cancellationToken = default
    )
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            DecoySnapshot current = snapshot();
            if (current.AccountKeys.Length == 0)
            {
                return 0;
            }
            long upTo = clock.GetUtcNow().UtcTicks - Settle.Ticks;
            int recovered = 0;
            await foreach (
                string tenant in identities.TenantKeysAsync(cancellationToken)
            )
            {
                using var limit =
                    CancellationTokenSource.CreateLinkedTokenSource(
                        cancellationToken
                    );
                limit.CancelAfter(TenantTimeout);
                try
                {
                    recovered += await SweepTenantAsync(
                        tenant,
                        current,
                        upTo,
                        limit.Token
                    );
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !cancellationToken.IsCancellationRequested
                    )
                {
                    // One tenant database never stops the others; its
                    // high-water mark stays, so the next pass retries.
                    logger.LogError(
                        "The decoy sweep of one identity database failed with {ErrorType}.",
                        error.GetType().Name
                    );
                }
            }
            return recovered;
        }
        finally
        {
            _gate.Release();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(
                TimeSpan.FromMilliseconds(
                    RandomNumberGenerator.GetInt32(
                        (int)Interval.TotalMilliseconds
                    )
                ),
                clock,
                stoppingToken
            );
            using PeriodicTimer timer = new(Interval, clock);
            do
            {
                try
                {
                    await RunOnceAsync(stoppingToken);
                }
                catch (Exception error)
                    when (error is not OperationCanceledException
                        || !stoppingToken.IsCancellationRequested
                    )
                {
                    logger.LogError(
                        "The decoy sweep failed with {ErrorType}.",
                        error.GetType().Name
                    );
                }
            } while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException)
            when (stoppingToken.IsCancellationRequested)
        {
            // Normal host shutdown.
        }
    }

    private async Task<int> SweepTenantAsync(
        string tenant,
        DecoySnapshot current,
        long upTo,
        CancellationToken cancellationToken
    )
    {
        long highWater = _highWater.TryGetValue(tenant, out long known)
            ? known
            : upTo
                - options.Value.SignalRetention.Ticks
                + options.Value.BucketSize.Ticks
                + MatchWindow.Ticks;
        if (highWater >= upTo)
        {
            return 0;
        }
        await using DbContext identity = await identities.CreateAsync(
            tenant,
            cancellationToken
        );
        await using TContext signals = await detection.CreateDbContextAsync(
            cancellationToken
        );
        var recoveredAt = new Dictionary<string, long>(StringComparer.Ordinal);
        int recovered = 0;
        foreach (string[] keys in current.AccountKeys.Chunk(ChunkSize))
        {
            (int count, bool complete) = await SweepChunkAsync(
                identity,
                signals,
                current,
                keys,
                highWater,
                upTo,
                recoveredAt,
                cancellationToken
            );
            recovered += count;
            if (!complete)
            {
                // The signal queue refused a signal: keep the mark so the
                // next pass looks at these rows again.
                return recovered;
            }
        }
        _highWater[tenant] = upTo;
        return recovered;
    }

    private async Task<(int Recovered, bool Complete)> SweepChunkAsync(
        DbContext identity,
        TContext signals,
        DecoySnapshot current,
        string[] keys,
        long highWater,
        long upTo,
        Dictionary<string, long> recoveredAt,
        CancellationToken cancellationToken
    )
    {
        const int PageSize = ChunkSize;
        int recovered = 0;
        long min = highWater + 1;
        var seen = new HashSet<Guid>();
        while (true)
        {
            int take = PageSize + seen.Count;
            long from = min;
            AuditRow[] page = await identity
                .Set<AuthenticationAuditRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.AccountKey != null
                    && keys.Contains(row.AccountKey)
                    && row.EventCode == EventCode
                    && row.OccurredUtcTicks >= from
                    && row.OccurredUtcTicks <= upTo
                )
                .OrderBy(row => row.OccurredUtcTicks)
                .Take(take)
                .Select(row => new AuditRow(
                    row.Id,
                    row.AccountKey!,
                    row.OccurredUtcTicks
                ))
                .ToArrayAsync(cancellationToken);
            AuditRow[] fresh = [.. page.Where(row => !seen.Contains(row.Id))];
            foreach (AuditRow[] group in fresh.Chunk(RowGroup))
            {
                (int count, bool complete) = await RecoverAsync(
                    signals,
                    current,
                    group,
                    recoveredAt,
                    cancellationToken
                );
                recovered += count;
                if (!complete)
                {
                    return (recovered, false);
                }
            }
            if (page.Length < take)
            {
                return (recovered, true);
            }
            long last = page[^1].Ticks;
            if (last != min)
            {
                seen.Clear();
            }
            min = last;
            foreach (AuditRow row in page.Where(row => row.Ticks == last))
            {
                seen.Add(row.Id);
            }
        }
    }

    // Matches one group of audit rows against the stored signals and queues
    // a signal for every row nothing covers.
    private async Task<(int Recovered, bool Complete)> RecoverAsync(
        TContext signals,
        DecoySnapshot current,
        AuditRow[] group,
        Dictionary<string, long> recoveredAt,
        CancellationToken cancellationToken
    )
    {
        long bucketTicks = options.Value.BucketSize.Ticks;
        var tags = new HashSet<string>(StringComparer.Ordinal);
        var buckets = new HashSet<long>();
        foreach (AuditRow row in group)
        {
            foreach (long bucket in Buckets(row.Ticks, bucketTicks))
            {
                buckets.Add(bucket);
                tags.Add(
                    crypto.Tag(
                        EfSignalStore<TContext>.SubjectPurpose,
                        row.AccountKey,
                        bucket
                    )
                );
            }
        }
        string[] tagList = [.. tags];
        long[] bucketList = [.. buckets];
        Dictionary<string, List<long>> known = await ReadTimesAsync(
            signals,
            tagList,
            bucketList,
            cancellationToken
        );
        int recovered = 0;
        foreach (AuditRow row in group)
        {
            if (
                Covered(known, row)
                || recoveredAt.TryGetValue(row.AccountKey, out long last)
                    && Math.Abs(row.Ticks - last) <= MatchWindow.Ticks
            )
            {
                continue;
            }
            DecoyEntry? entry = current.FindAccountKey(row.AccountKey);
            if (entry is null || entry.Drill && drill?.IsOpen == true)
            {
                // A decoy the snapshot no longer holds, or the drill's own
                // while a drill is registered with its gate open, whose
                // attempts the drill reports itself. Without a drill a drill
                // entry is swept like any decoy.
                continue;
            }
            var signal = new SecuritySignal(
                Guid.NewGuid(),
                SecurityRules.DecoyLoginAttempt,
                SecuritySeverity.High,
                new DateTimeOffset(row.Ticks, TimeSpan.Zero)
            )
            {
                PlacementKey = entry.PlacementKey,
                SubjectKey = row.AccountKey,
                DecoyEntryId = entry.Id,
                Detail = "recovered from the audit trail",
            };
            // The signal's rule and severity are constants and the writer
            // clips text, so a refusal here means a full queue.
            if (!writer.TryWrite(signal))
            {
                return (recovered, false);
            }
            recoveredAt[row.AccountKey] = row.Ticks;
            recovered++;
            DetectionTelemetry.SweepRecovered.Add(1);
        }
        return (recovered, true);
    }

    // The bucket of a row and, within the match window of a boundary, the
    // neighbouring bucket on that side.
    private static IEnumerable<long> Buckets(long ticks, long bucketTicks)
    {
        long bucket = ticks - ticks % bucketTicks;
        yield return bucket;
        if (ticks - bucket <= MatchWindow.Ticks)
        {
            yield return bucket - bucketTicks;
        }
        if (bucket + bucketTicks - ticks <= MatchWindow.Ticks)
        {
            yield return bucket + bucketTicks;
        }
    }

    private static bool Covered(
        Dictionary<string, List<long>> known,
        AuditRow row
    )
    {
        if (!known.TryGetValue(row.AccountKey, out List<long>? times))
        {
            return false;
        }
        int index = times.BinarySearch(row.Ticks - MatchWindow.Ticks);
        if (index < 0)
        {
            index = ~index;
        }
        return index < times.Count
            && times[index] <= row.Ticks + MatchWindow.Ticks;
    }

    // The sorted times of the password-rule signals stored under these tags,
    // by decoded subject key. Rows are streamed, never held sealed.
    private async Task<Dictionary<string, List<long>>> ReadTimesAsync(
        TContext signals,
        string[] tags,
        long[] buckets,
        CancellationToken cancellationToken
    )
    {
        var times = new Dictionary<string, List<long>>(StringComparer.Ordinal);
        int unreadable = 0;
        IAsyncEnumerable<SecuritySignalRecord> rows = signals
            .Set<SecuritySignalRecord>()
            .AsNoTracking()
            .Where(row =>
                row.SubjectTag != null
                && tags.Contains(row.SubjectTag)
                && buckets.Contains(row.HourBucket)
            )
            .AsAsyncEnumerable();
        await foreach (
            SecuritySignalRecord row in rows.WithCancellation(cancellationToken)
        )
        {
            SecuritySignal signal;
            try
            {
                signal = codec.Decode(
                    crypto.Unseal(
                        DetectionTableNames.Signals,
                        row.Id,
                        row.Sealed
                    )
                );
            }
            catch (Exception error)
                when (error
                        is CryptographicException
                            or FormatException
                            or ArgumentException
                )
            {
                // Cannot be matched; the row is treated as absent.
                unreadable++;
                continue;
            }
            if (
                signal.SubjectKey is { } key
                && PasswordRules.Contains(signal.Rule)
            )
            {
                if (!times.TryGetValue(key, out List<long>? list))
                {
                    list = [];
                    times[key] = list;
                }
                list.Add(signal.OccurredAt.UtcTicks);
            }
        }
        if (unreadable > 0)
        {
            logger.LogError(
                "The decoy sweep skipped {Count} unreadable signal rows.",
                unreadable
            );
        }
        foreach (List<long> list in times.Values)
        {
            list.Sort();
        }
        return times;
    }

    private sealed record AuditRow(Guid Id, string AccountKey, long Ticks)
    {
        public override string ToString() => "[audit row]";
    }
}
