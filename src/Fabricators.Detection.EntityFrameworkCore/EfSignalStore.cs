using System.Data.Common;
using Fabricators.Application.Security.Detection;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.EntityFrameworkCore;

// Seals and stores signals, and runs admission over the marker table, in one
// transaction per flush (design 7.2 step 2). Row ids are fresh random
// GUIDs, never the caller's signal id, so an id carries no time. A marker or
// counter another node inserted first makes the insert fail; the whole
// attempt rolls back and runs again against the new state. Marker hits of
// one flush are summed in memory and applied with one UPDATE per key, and a
// cap that refused is remembered for the rest of the flush.
internal sealed class EfSignalStore<TContext>(
    IDbContextFactory<TContext> factory,
    IDetectionCrypto crypto,
    ISignalPlaintextCodec signalCodec,
    IAlertPlaintextCodec alertCodec,
    AlertAdmission admission,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    ILogger<EfSignalStore<TContext>> logger
) : ISignalStore
    where TContext : DbContext
{
    internal const string SubjectPurpose = "subject";
    internal const string PlacementPurpose = "placement";

    // An update is created once the window has been over this long.
    internal static readonly TimeSpan CloseGrace = TimeSpan.FromSeconds(30);

    private const int Attempts = 3;
    private const int WindowBatch = 100;

    private static readonly AlertDeliveryState[] DeliveryStates =
    [
        AlertDeliveryState.Pending,
        AlertDeliveryState.Leased,
        AlertDeliveryState.Delivered,
        AlertDeliveryState.Failed,
    ];

    public async Task WriteAsync(
        IReadOnlyList<SecuritySignal> batch,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(batch);
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await WriteOnceAsync(batch, cancellationToken);
                return;
            }
            catch (Exception error)
                when (attempt < Attempts
                    && error is DbUpdateException or DbException
                )
            {
                logger.LogWarning(
                    "Signal flush attempt {Attempt} failed with {ErrorType}.",
                    attempt,
                    error.GetType().Name
                );
                await Task.Delay(
                    TimeSpan.FromMilliseconds(50 * attempt),
                    cancellationToken
                );
            }
        }
    }

    public async Task<int> CloseWindowsAsync(
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset now = clock.GetUtcNow();
        long closedBefore = now.UtcTicks - CloseGrace.Ticks;
        SecurityAlertMarkerRecord[] candidates;
        await using (
            TContext reader = await factory.CreateDbContextAsync(
                cancellationToken
            )
        )
        {
            candidates = await reader
                .Set<SecurityAlertMarkerRecord>()
                .AsNoTracking()
                .Where(marker =>
                    marker.AlertId != null
                    && marker.WindowEndBucket <= closedBefore
                    && marker.Count > marker.DeliveredCount
                )
                .OrderBy(marker => marker.WindowEndBucket)
                .ThenBy(marker => marker.Key)
                .Take(WindowBatch)
                .ToArrayAsync(cancellationToken);
        }
        int created = 0;
        foreach (SecurityAlertMarkerRecord marker in candidates)
        {
            try
            {
                if (await CloseOneAsync(marker, now, cancellationToken))
                {
                    created++;
                }
            }
            catch (Exception error)
                when (error is DbUpdateException or DbException)
            {
                // The claim rolled back with the transaction; the next pass
                // finds the window again.
                logger.LogWarning(
                    "Closing an alert window failed with {ErrorType}.",
                    error.GetType().Name
                );
            }
        }
        return created;
    }

    private async Task WriteOnceAsync(
        IReadOnlyList<SecuritySignal> batch,
        CancellationToken cancellationToken
    )
    {
        DetectionOptions settings = options.Value;
        DateTimeOffset now = clock.GetUtcNow();
        Dictionary<string, int> suppressed = new(StringComparer.Ordinal);
        int unencodable = 0;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        var ledger = new EfMarkerLedger(context);
        foreach (SecuritySignal signal in batch)
        {
            SecuritySignalRecord row;
            try
            {
                row = SealSignal(signal, settings);
            }
            catch (ArgumentException)
            {
                // One bad signal never rolls back the batch.
                unencodable++;
                continue;
            }
            context.Add(row);
            Admission decision = await admission.AdmitAsync(
                signal,
                ledger,
                now,
                cancellationToken
            );
            if (decision.Suppressed is { } capClass)
            {
                suppressed[capClass] =
                    suppressed.GetValueOrDefault(capClass) + 1;
            }
            if (decision.Alert is { } admitted)
            {
                AddDeliveries(context, admitted, now);
            }
        }
        await ledger.FlushAsync(cancellationToken);
        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        Report(suppressed, unencodable);
    }

    private SecuritySignalRecord SealSignal(
        SecuritySignal signal,
        DetectionOptions settings
    )
    {
        var id = Guid.NewGuid();
        long bucket = crypto.Bucket(signal.OccurredAt);
        byte[] plaintext = signalCodec.Encode(signal);
        return new SecuritySignalRecord
        {
            Id = id,
            HourBucket = bucket,
            SubjectTag = Tag(SubjectPurpose, signal.SubjectKey, bucket),
            PlacementTag = Tag(PlacementPurpose, signal.PlacementKey, bucket),
            Sealed = crypto.Seal(DetectionTableNames.Signals, id, plaintext),
            DrillRunId = signal.DrillRunId,
            // The end of the bucket that holds the retention instant, so a
            // row is never purged early.
            ExpiresBucket =
                crypto.Bucket(signal.OccurredAt + settings.SignalRetention)
                + settings.BucketSize.Ticks,
        };
    }

    // A row without the value gets a random tag, so a null does not mark
    // honeypot rows apart from account rows.
    private string Tag(string purpose, string? value, long bucket) =>
        string.IsNullOrEmpty(value)
            ? crypto.RandomTag()
            : crypto.Tag(purpose, value, bucket);

    private void AddDeliveries(
        TContext context,
        AdmittedAlert admitted,
        DateTimeOffset now
    )
    {
        long bucket = crypto.Bucket(now);
        byte[] plaintext = alertCodec.Encode(admitted.Alert);
        foreach (string sink in admitted.Sinks)
        {
            var id = Guid.NewGuid();
            context.Add(
                new SecurityAlertDeliveryRecord
                {
                    Id = id,
                    AlertId = admitted.Alert.Id,
                    Sink = sink,
                    State = AlertDeliveryState.Pending,
                    // Due at its creation bucket, already in the past.
                    DueUtcTicks = bucket,
                    Sealed = crypto.Seal(
                        DetectionTableNames.Deliveries,
                        id,
                        plaintext
                    ),
                    CreatedBucket = bucket,
                    DrillRunId = admitted.Alert.DrillRunId,
                }
            );
        }
    }

    private static void Report(
        Dictionary<string, int> suppressed,
        int unencodable
    )
    {
        foreach ((string capClass, int count) in suppressed)
        {
            DetectionTelemetry.AlertsSuppressed.Add(
                count,
                new KeyValuePair<string, object?>("cap", capClass)
            );
        }
        if (unencodable > 0)
        {
            DetectionTelemetry.SignalsDropped.Add(
                unencodable,
                new KeyValuePair<string, object?>("reason", "unencodable")
            );
        }
    }

    // Creates the update alert of one closed window, claimed by a CAS on
    // DeliveredCount so two nodes never both send it.
    private async Task<bool> CloseOneAsync(
        SecurityAlertMarkerRecord candidate,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        DbSet<SecurityAlertMarkerRecord> markers =
            context.Set<SecurityAlertMarkerRecord>();
        string key = candidate.Key;
        int delivered = candidate.DeliveredCount;
        int claimed = await markers
            .Where(marker =>
                marker.Key == key
                && marker.DeliveredCount == delivered
                && marker.Count > marker.DeliveredCount
            )
            .ExecuteUpdateAsync(
                update =>
                    update.SetProperty(
                        marker => marker.DeliveredCount,
                        marker => marker.Count
                    ),
                cancellationToken
            );
        if (claimed == 0 || candidate.AlertId is not { } alertId)
        {
            return false;
        }
        int total = await markers
            .Where(marker => marker.Key == key)
            .Select(marker => marker.DeliveredCount)
            .SingleAsync(cancellationToken);
        SecurityAlert? basis = await FindBasisAsync(
            context,
            candidate,
            alertId,
            cancellationToken
        );
        if (basis is null)
        {
            // No sink took the first alert (or its rows are gone): nothing
            // to update. The claim stands.
            await transaction.CommitAsync(cancellationToken);
            return false;
        }
        SecurityAlert updateAlert = basis with
        {
            Update = true,
            Count = total,
            LastSeenAt = new DateTimeOffset(
                candidate.WindowEndBucket,
                TimeSpan.Zero
            ),
        };
        var ledger = new EfMarkerLedger(context);
        Admission result = await admission.AdmitUpdateAsync(
            updateAlert,
            ledger,
            now,
            cancellationToken
        );
        if (result.Alert is { } admitted)
        {
            AddDeliveries(context, admitted, now);
        }
        await ledger.FlushAsync(cancellationToken);
        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        Dictionary<string, int> suppressed = new(StringComparer.Ordinal);
        if (result.Suppressed is { } capClass)
        {
            suppressed[capClass] = 1;
        }
        Report(suppressed, 0);
        return result.Alert is not null;
    }

    // The first alert of the window, rebuilt from any delivery row of the
    // alert id. A row created inside the window is due at its creation bucket
    // until a retry moves it; one created later (a signal with an old time)
    // or parked by a retry lies between the window end and the marker's
    // expiry. Two reads over the (State, DueUtcTicks) index cover both, the
    // second only when the first finds nothing.
    private async Task<SecurityAlert?> FindBasisAsync(
        TContext context,
        SecurityAlertMarkerRecord marker,
        Guid alertId,
        CancellationToken cancellationToken
    )
    {
        long windowEnd = marker.WindowEndBucket;
        long start = windowEnd - AlertKeys.Window.Ticks;
        long expires = marker.ExpiresBucket;
        DbSet<SecurityAlertDeliveryRecord> deliveries =
            context.Set<SecurityAlertDeliveryRecord>();
        SecurityAlertDeliveryRecord[] rows = await deliveries
            .AsNoTracking()
            .Where(row =>
                DeliveryStates.Contains(row.State)
                && row.DueUtcTicks >= start
                && row.DueUtcTicks < windowEnd
                && row.AlertId == alertId
            )
            .OrderBy(row => row.CreatedBucket)
            .ThenBy(row => row.Id)
            .Take(5)
            .ToArrayAsync(cancellationToken);
        if (rows.Length == 0)
        {
            rows = await deliveries
                .AsNoTracking()
                .Where(row =>
                    DeliveryStates.Contains(row.State)
                    && row.DueUtcTicks >= windowEnd
                    && row.DueUtcTicks <= expires
                    && row.AlertId == alertId
                )
                .OrderBy(row => row.CreatedBucket)
                .ThenBy(row => row.Id)
                .Take(5)
                .ToArrayAsync(cancellationToken);
        }
        foreach (SecurityAlertDeliveryRecord row in rows)
        {
            try
            {
                SecurityAlert alert = alertCodec.Decode(
                    crypto.Unseal(
                        DetectionTableNames.Deliveries,
                        row.Id,
                        row.Sealed
                    )
                );
                if (alert.Id == alertId && !alert.Update)
                {
                    return alert;
                }
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                logger.LogError(
                    "An alert delivery row could not be read while closing its window."
                );
            }
        }
        return null;
    }

    // The marker operations of one flush attempt. Hits and new keys are kept
    // in memory so several signals of one batch never insert the same key
    // twice, and a cap found full is not asked again.
    private sealed class EfMarkerLedger(TContext context) : IMarkerLedger
    {
        private readonly Dictionary<string, Guid> _alerts = new(
            StringComparer.Ordinal
        );
        private readonly Dictionary<string, int> _hits = new(
            StringComparer.Ordinal
        );
        private readonly HashSet<string> _counters = new(
            StringComparer.Ordinal
        );
        private readonly HashSet<string> _full = new(StringComparer.Ordinal);

        private DbSet<SecurityAlertMarkerRecord> Markers =>
            context.Set<SecurityAlertMarkerRecord>();

        public async Task<Guid?> HitAsync(
            string key,
            CancellationToken cancellationToken
        )
        {
            if (!_alerts.TryGetValue(key, out Guid alertId))
            {
                Guid? stored = await Markers
                    .AsNoTracking()
                    .Where(marker => marker.Key == key)
                    .Select(marker => marker.AlertId)
                    .FirstOrDefaultAsync(cancellationToken);
                if (stored is not { } found)
                {
                    return null;
                }
                alertId = found;
                _alerts[key] = alertId;
            }
            _hits[key] = _hits.GetValueOrDefault(key) + 1;
            return alertId;
        }

        public async Task CreateAsync(
            MarkerSpec marker,
            Guid alertId,
            CancellationToken cancellationToken
        )
        {
            Markers.Add(
                new SecurityAlertMarkerRecord
                {
                    Key = marker.Key,
                    AlertId = alertId,
                    Count = 1,
                    DeliveredCount = 1,
                    WindowEndBucket = marker.WindowEndBucket,
                    ExpiresBucket = marker.ExpiresBucket,
                    DrillRunId = marker.DrillRunId,
                }
            );
            await context.SaveChangesAsync(cancellationToken);
            _alerts[marker.Key] = alertId;
        }

        public async Task<bool> TryTakeAsync(
            MarkerSpec marker,
            int cap,
            CancellationToken cancellationToken
        )
        {
            string key = marker.Key;
            if (_full.Contains(key))
            {
                return false;
            }
            int taken = await Markers
                .Where(row => row.Key == key && row.Count < cap)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.Count,
                            row => row.Count + 1
                        ),
                    cancellationToken
                );
            if (taken == 1)
            {
                return true;
            }
            if (
                _counters.Contains(key)
                || await Markers.AnyAsync(
                    row => row.Key == key,
                    cancellationToken
                )
            )
            {
                _full.Add(key);
                return false;
            }
            Markers.Add(
                new SecurityAlertMarkerRecord
                {
                    Key = key,
                    Count = 1,
                    WindowEndBucket = marker.WindowEndBucket,
                    ExpiresBucket = marker.ExpiresBucket,
                    DrillRunId = marker.DrillRunId,
                }
            );
            await context.SaveChangesAsync(cancellationToken);
            _counters.Add(key);
            return true;
        }

        public async Task ReleaseAsync(
            string key,
            CancellationToken cancellationToken
        ) =>
            await Markers
                .Where(row => row.Key == key && row.Count > 0)
                .ExecuteUpdateAsync(
                    update =>
                        update.SetProperty(
                            row => row.Count,
                            row => row.Count - 1
                        ),
                    cancellationToken
                );

        // Applies the summed hits, one UPDATE per key.
        public async Task FlushAsync(CancellationToken cancellationToken)
        {
            foreach ((string key, int hits) in _hits)
            {
                await Markers
                    .Where(row => row.Key == key)
                    .ExecuteUpdateAsync(
                        update =>
                            update.SetProperty(
                                row => row.Count,
                                row => row.Count + hits
                            ),
                        cancellationToken
                    );
            }
        }
    }
}
