using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Detection.Signals;

namespace Tasselli.Detection.EntityFrameworkCore;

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
    ILogger<EfSignalStore<TContext>> logger,
    AlertDispatchWake? wake = null
) : ISignalStore
    where TContext : DbContext
{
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
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                // A retrying execution strategy, which refuses a transaction
                // it does not run, owns the transient failures of one
                // attempt; the loop retries what it does not, such as a
                // marker another node inserted first.
                await (
                    strategy.RetriesOnFailure
                        ? strategy.ExecuteAsync(() =>
                            WriteOnceAsync(batch, cancellationToken)
                        )
                        : WriteOnceAsync(batch, cancellationToken)
                );
                return;
            }
            catch (Exception error) when (StoreFailure.Is(error))
            {
                logger.LogWarning(
                    "Signal flush attempt {Attempt} failed with {ErrorType}.",
                    attempt,
                    error.GetType().Name
                );
                if (attempt >= Attempts)
                {
                    // The database, not the batch, is the problem; the caller
                    // keeps the batch.
                    throw;
                }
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
        if (candidates.Length == 0)
        {
            return 0;
        }
        int created = 0;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        IExecutionStrategy strategy =
            context.Database.CreateExecutionStrategy();
        foreach (SecurityAlertMarkerRecord marker in candidates)
        {
            try
            {
                if (
                    await (
                        strategy.RetriesOnFailure
                            ? strategy.ExecuteAsync(() =>
                                CloseOneAsync(marker, now, cancellationToken)
                            )
                            : CloseOneAsync(marker, now, cancellationToken)
                    )
                )
                {
                    created++;
                }
            }
            catch (Exception error)
                when (StoreFailure.Is(error)
                    || error is RetryLimitExceededException
                )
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
        bool delivered = false;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // A failed save abandons the attempt with its transaction.
        context.Database.AutoSavepointsEnabled = false;
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        var ledger = new EfMarkerLedger(context);
        foreach (SecuritySignal signal in batch)
        {
            SecuritySignalRecord row;
            try
            {
                row = SealSignal(signal, settings);
                // Admission encodes the alert after it has changed markers,
                // so a signal that cannot be encoded as an alert must fail
                // here, before it does.
                alertCodec.Encode(Probe(signal));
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
                delivered |= !admitted.Sinks.IsEmpty;
            }
        }
        await ledger.FlushAsync(cancellationToken);
        await context.SaveChangesAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        if (delivered)
        {
            wake?.Signal();
        }
        Report(suppressed, unencodable);
    }

    private static SecurityAlert Probe(SecuritySignal signal) =>
        new(
            signal.Id,
            signal.Rule,
            signal.Severity,
            signal.OccurredAt,
            signal.OccurredAt,
            1
        )
        {
            PlacementKey = signal.PlacementKey,
            SourceAddress = signal.SourcePartition,
            Detail = signal.Detail,
            DrillRunId = signal.DrillRunId,
        };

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
            // A row without a subject gets a random tag, so a null does not
            // mark honeypot rows apart from account rows.
            SubjectTag = string.IsNullOrEmpty(signal.SubjectKey)
                ? crypto.RandomTag()
                : SubjectTags.Write(crypto, signal.SubjectKey, bucket),
            // Nothing reads the placement tag, so it is random: a keyed tag
            // would count the signals of one placement per bucket.
            PlacementTag = crypto.RandomTag(),
            Sealed = crypto.Seal(DetectionTableNames.Signals, id, plaintext),
            DrillRunId = signal.DrillRunId,
            // The end of the bucket that holds the retention instant, so a
            // row is never purged early.
            ExpiresBucket =
                crypto.Bucket(signal.OccurredAt + settings.SignalRetention)
                + settings.BucketSize.Ticks,
        };
    }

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
        // A failed save abandons the attempt with its transaction.
        context.Database.AutoSavepointsEnabled = false;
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
        if (result.Alert is { Sinks.IsEmpty: false })
        {
            wake?.Signal();
        }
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

    // The marker operations of one flush attempt. Everything is counted in
    // memory: a key is read from the database once, hits and takes only move
    // the in-memory number, and FlushAsync writes the result with one
    // statement per key in key order, so two nodes locking the same keys
    // always lock them in the same order. Counts are exact per node and
    // soft across nodes (two nodes can each admit up to a cap from the same
    // starting value); a key another node inserted first fails the insert
    // and the attempt runs again.
    private sealed class EfMarkerLedger(TContext context) : IMarkerLedger
    {
        private readonly Dictionary<string, Entry> _entries = new(
            StringComparer.Ordinal
        );

        private DbSet<SecurityAlertMarkerRecord> Markers =>
            context.Set<SecurityAlertMarkerRecord>();

        public async Task<Guid?> HitAsync(
            string key,
            CancellationToken cancellationToken
        )
        {
            if (!_entries.TryGetValue(key, out Entry? entry))
            {
                var stored = await Markers
                    .AsNoTracking()
                    .Where(marker => marker.Key == key)
                    .Select(marker => new { marker.AlertId, marker.Count })
                    .FirstOrDefaultAsync(cancellationToken);
                if (stored?.AlertId is not { } found)
                {
                    return null;
                }
                entry = new Entry(null, found, true, stored.Count);
                _entries[key] = entry;
            }
            if (entry.AlertId is not { } alertId)
            {
                return null;
            }
            entry.Delta++;
            return alertId;
        }

        public Task CreateAsync(
            MarkerSpec marker,
            Guid alertId,
            CancellationToken cancellationToken
        )
        {
            // Count 1 and already delivered once; later hits add to Delta.
            _entries[marker.Key] = new Entry(marker, alertId, false, 0)
            {
                Delta = 1,
            };
            return Task.CompletedTask;
        }

        public async Task<int> TryTakeAsync(
            IReadOnlyList<CapTake> takes,
            CancellationToken cancellationToken
        )
        {
            var entries = new Entry[takes.Count];
            for (int i = 0; i < takes.Count; i++)
            {
                entries[i] = await CounterAsync(takes[i], cancellationToken);
                if (entries[i].Count + entries[i].Delta >= takes[i].Limit)
                {
                    return i;
                }
            }
            foreach (Entry entry in entries)
            {
                entry.Delta++;
            }
            return -1;
        }

        // Writes the net change of every key, in key order.
        public async Task FlushAsync(CancellationToken cancellationToken)
        {
            foreach (
                KeyValuePair<string, Entry> pair in _entries.OrderBy(
                    pair => pair.Key,
                    StringComparer.Ordinal
                )
            )
            {
                string key = pair.Key;
                Entry entry = pair.Value;
                if (entry.Delta == 0)
                {
                    continue;
                }
                if (entry.Exists)
                {
                    int delta = entry.Delta;
                    // The count stops at the largest number its column holds.
                    int last = int.MaxValue - delta;
                    await Markers
                        .Where(row => row.Key == key)
                        .ExecuteUpdateAsync(
                            update =>
                                update.SetProperty(
                                    row => row.Count,
                                    row =>
                                        row.Count > last
                                            ? int.MaxValue
                                            : row.Count + delta
                                ),
                            cancellationToken
                        );
                    continue;
                }
                MarkerSpec spec = entry.Spec!.Value;
                Markers.Add(
                    new SecurityAlertMarkerRecord
                    {
                        Key = key,
                        AlertId = entry.AlertId,
                        Count = entry.Delta,
                        DeliveredCount = entry.AlertId is null ? 0 : 1,
                        WindowEndBucket = spec.WindowEndBucket,
                        ExpiresBucket = spec.ExpiresBucket,
                        DrillRunId = spec.DrillRunId,
                    }
                );
                await context.SaveChangesAsync(cancellationToken);
            }
        }

        private async Task<Entry> CounterAsync(
            CapTake take,
            CancellationToken cancellationToken
        )
        {
            string key = take.Marker.Key;
            if (_entries.TryGetValue(key, out Entry? entry))
            {
                return entry;
            }
            int? stored = await Markers
                .AsNoTracking()
                .Where(marker => marker.Key == key)
                .Select(marker => (int?)marker.Count)
                .FirstOrDefaultAsync(cancellationToken);
            entry = new Entry(
                take.Marker,
                null,
                stored is not null,
                stored ?? 0
            );
            _entries[key] = entry;
            return entry;
        }

        // A marker as the flush knows it: Count is what the database held,
        // Delta what this flush adds.
        private sealed class Entry(
            MarkerSpec? spec,
            Guid? alertId,
            bool exists,
            int count
        )
        {
            public MarkerSpec? Spec { get; } = spec;

            public Guid? AlertId { get; } = alertId;

            public bool Exists { get; } = exists;

            public int Count { get; } = count;

            public int Delta { get; set; }
        }
    }
}
