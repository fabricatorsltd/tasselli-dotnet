using System.Security.Cryptography;
using Fabricators.Application.Security.Detection;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Detection.Signals;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;

namespace Fabricators.Detection.EntityFrameworkCore;

// Erasure for a real data subject (design 14). Tags change per bucket, so
// the subject's tag is computed for every bucket inside the retention
// (4,320 for 180 days of hourly buckets), looked up in chunks of 1,000, and
// each signal found is re-sealed without its source, detail and actor; the
// rule, severity and time stay. Delivery rows have no link to a signal, so
// the alert of each erased signal is found through its dedup marker (the key
// is recomputed from the decoded signal) and every delivery of that alert, in
// any state, is re-sealed without source and detail, update alerts included.
// A delivered row must go too: the update alert of a later window close is
// rebuilt from it. For each signal the deliveries are cleared before the
// signal is re-sealed, so an interrupted erasure is finished by calling it
// again. Rows already erased change nothing, so a finished erasure returns 0.
internal sealed class EfSecuritySignalEraser<TContext>(
    IDbContextFactory<TContext> factory,
    IDetectionCrypto crypto,
    ISignalPlaintextCodec signalCodec,
    IAlertPlaintextCodec alertCodec,
    IOptions<DetectionOptions> options,
    TimeProvider clock
) : ISecuritySignalEraser
    where TContext : DbContext
{
    internal const int TagChunk = 1000;
    private const int Page = 200;

    private static readonly AlertDeliveryState[] AnyState =
    [
        AlertDeliveryState.Pending,
        AlertDeliveryState.Leased,
        AlertDeliveryState.Delivered,
        AlertDeliveryState.Failed,
    ];

    public async Task<int> EraseSubjectAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        string subjectKey = AuthenticationRules.SubjectKey(subject);
        DetectionOptions settings = options.Value;
        long step = settings.BucketSize.Ticks;
        DateTimeOffset now = clock.GetUtcNow();
        // One bucket of slack on each side for the clock and the retention
        // edge.
        long first = crypto.Bucket(now - settings.SignalRetention) - step;
        long last = crypto.Bucket(now) + step;
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        // Alerts whose deliveries this call has already cleared.
        Dictionary<Guid, AlertWindow> alerts = [];
        int changed = 0;
        List<string> tags = new(TagChunk);
        for (long bucket = first; bucket <= last; bucket += step)
        {
            tags.Add(
                crypto.Tag(
                    EfSignalStore<TContext>.SubjectPurpose,
                    subjectKey,
                    bucket
                )
            );
            if (tags.Count == TagChunk || bucket + step > last)
            {
                changed += await EraseSignalsAsync(
                    context,
                    [.. tags],
                    subjectKey,
                    alerts,
                    cancellationToken
                );
                tags.Clear();
            }
        }
        return changed;
    }

    private async Task<int> EraseSignalsAsync(
        TContext context,
        string[] tags,
        string subjectKey,
        Dictionary<Guid, AlertWindow> alerts,
        CancellationToken cancellationToken
    )
    {
        int changed = 0;
        for (int skip = 0; ; skip += Page)
        {
            // Sealed bodies change but the filter and the order do not, so
            // paging by offset stays stable while rows are rewritten.
            SecuritySignalRecord[] rows = await context
                .Set<SecuritySignalRecord>()
                .AsNoTracking()
                .Where(row => tags.Contains(row.SubjectTag!))
                .OrderBy(row => row.Id)
                .Skip(skip)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            foreach (SecuritySignalRecord row in rows)
            {
                changed += await EraseSignalAsync(
                    context,
                    row,
                    subjectKey,
                    alerts,
                    cancellationToken
                );
            }
            if (rows.Length < Page)
            {
                return changed;
            }
        }
    }

    private async Task<int> EraseSignalAsync(
        TContext context,
        SecuritySignalRecord row,
        string subjectKey,
        Dictionary<Guid, AlertWindow> alerts,
        CancellationToken cancellationToken
    )
    {
        SecuritySignal signal;
        try
        {
            signal = signalCodec.Decode(
                crypto.Unseal(DetectionTableNames.Signals, row.Id, row.Sealed)
            );
        }
        catch (Exception error)
            when (error is CryptographicException or FormatException)
        {
            return 0;
        }
        if (
            !string.Equals(
                signal.SubjectKey,
                subjectKey,
                StringComparison.Ordinal
            )
        )
        {
            return 0;
        }
        string dedup = AlertKeys.Dedup(crypto, signal);
        var marker = await context
            .Set<SecurityAlertMarkerRecord>()
            .AsNoTracking()
            .Where(item => item.Key == dedup)
            .Select(item => new
            {
                item.AlertId,
                item.WindowEndBucket,
                item.ExpiresBucket,
            })
            .FirstOrDefaultAsync(cancellationToken);
        int changed = 0;
        if (marker?.AlertId is { } found && !alerts.ContainsKey(found))
        {
            var window = new AlertWindow(
                marker.WindowEndBucket - AlertKeys.Window.Ticks,
                marker.ExpiresBucket
            );
            // The deliveries go first: once the signal is re-sealed its
            // dedup key can no longer be recomputed, so an erasure that
            // stops here is finished by calling it again.
            changed += await EraseDeliveriesAsync(
                context,
                new Dictionary<Guid, AlertWindow> { [found] = window },
                cancellationToken
            );
            alerts[found] = window;
        }
        if (
            signal.SourcePartition is null
            && signal.Detail is null
            && signal.ActorKey is null
        )
        {
            return changed;
        }
        byte[] resealed = crypto.Seal(
            DetectionTableNames.Signals,
            row.Id,
            signalCodec.Encode(
                signal with
                {
                    SourcePartition = null,
                    Detail = null,
                    ActorKey = null,
                }
            )
        );
        Guid id = row.Id;
        return changed
            + await context
                .Set<SecuritySignalRecord>()
                .Where(item => item.Id == id)
                .ExecuteUpdateAsync(
                    update => update.SetProperty(item => item.Sealed, resealed),
                    cancellationToken
                );
    }

    // The rows of an alert have due times from its window start (a retry may
    // park one later) up to its marker's expiry, so the (State, DueUtcTicks)
    // index bounds the read.
    private async Task<int> EraseDeliveriesAsync(
        TContext context,
        Dictionary<Guid, AlertWindow> alerts,
        CancellationToken cancellationToken
    )
    {
        int changed = 0;
        foreach (
            KeyValuePair<Guid, AlertWindow>[] chunk in alerts.Chunk(TagChunk)
        )
        {
            Guid[] ids = [.. chunk.Select(pair => pair.Key)];
            long from = chunk.Min(pair => pair.Value.Start);
            long to = chunk.Max(pair => pair.Value.Expires);
            for (int skip = 0; ; skip += Page)
            {
                SecurityAlertDeliveryRecord[] rows = await context
                    .Set<SecurityAlertDeliveryRecord>()
                    .AsNoTracking()
                    .Where(row =>
                        AnyState.Contains(row.State)
                        && row.DueUtcTicks >= from
                        && row.DueUtcTicks <= to
                        && ids.Contains(row.AlertId)
                    )
                    .OrderBy(row => row.Id)
                    .Skip(skip)
                    .Take(Page)
                    .ToArrayAsync(cancellationToken);
                foreach (SecurityAlertDeliveryRecord row in rows)
                {
                    changed += await EraseDeliveryAsync(
                        context,
                        row,
                        cancellationToken
                    );
                }
                if (rows.Length < Page)
                {
                    break;
                }
            }
        }
        return changed;
    }

    private async Task<int> EraseDeliveryAsync(
        TContext context,
        SecurityAlertDeliveryRecord row,
        CancellationToken cancellationToken
    )
    {
        SecurityAlert alert;
        try
        {
            alert = alertCodec.Decode(
                crypto.Unseal(
                    DetectionTableNames.Deliveries,
                    row.Id,
                    row.Sealed
                )
            );
        }
        catch (Exception error)
            when (error is CryptographicException or FormatException)
        {
            return 0;
        }
        if (alert.SourceAddress is null && alert.Detail is null)
        {
            return 0;
        }
        byte[] resealed = crypto.Seal(
            DetectionTableNames.Deliveries,
            row.Id,
            alertCodec.Encode(
                alert with
                {
                    SourceAddress = null,
                    Detail = null,
                }
            )
        );
        Guid id = row.Id;
        return await context
            .Set<SecurityAlertDeliveryRecord>()
            .Where(item => item.Id == id)
            .ExecuteUpdateAsync(
                update => update.SetProperty(item => item.Sealed, resealed),
                cancellationToken
            );
    }

    private readonly record struct AlertWindow(long Start, long Expires)
    {
        public override string ToString() => "[alert window]";
    }
}
