using System.Collections.Immutable;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection.Signals;

namespace Tasselli.Detection.EntityFrameworkCore;

// Erasure of a subject's signals (subject erasure design 3.3). Tags change
// per bucket, so the subject's tags (every slot and the legacy one,
// SubjectTags) are computed for every bucket inside the retention and
// looked up in chunks of at most 1,000 tags, paged by key (Id > last), never
// by offset: deleted rows would shift an offset, and unreadable rows stay.
// Delivery rows have no link to a signal, so the alert of each signal is
// found through its dedup marker (the key is recomputed from the decoded
// signal) and every delivery of that alert, in any state, is re-sealed
// without source and detail, update alerts included. The deliveries go
// first, so an interrupted erasure is finished by calling it again.
// A real subject's signals are then deleted. A decoy's are kept and only
// re-sealed without source, detail and actor: they are intrusion evidence.
// The decoy check is the catalog's fail-closed lookup, before any write.
// Named actor keys are removed from every other signal inside the
// retention, which decrypts each of them. Probe runs every read and writes
// nothing (the decoy run of the subject erasure).
internal sealed class EfSecuritySignalEraser<TContext>(
    IDbContextFactory<TContext> factory,
    IDetectionCrypto crypto,
    ISignalPlaintextCodec signalCodec,
    IAlertPlaintextCodec alertCodec,
    IOptions<DetectionOptions> options,
    TimeProvider clock,
    IDecoyCatalog? catalog = null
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

    public async Task<SecuritySignalErasure> EraseSubjectAsync(
        AuthenticationSubject subject,
        ImmutableArray<string> actorKeys,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        SignalErasureCounts counts = await EraseAccountKeyAsync(
            AuthenticationRules.SubjectKey(subject),
            actorKeys,
            probe: false,
            cancellationToken
        );
        return new(
            counts.Deleted,
            counts.Redacted + counts.Deliveries,
            counts.Unreadable
        );
    }

    internal async Task<SignalErasureCounts> EraseAccountKeyAsync(
        string subjectKey,
        ImmutableArray<string> actorKeys,
        bool probe,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(subjectKey);
        string[] actors =
        [
            .. (actorKeys.IsDefault ? [] : actorKeys)
                .Select(AuthenticationRules.ActorKey)
                .Distinct(StringComparer.Ordinal),
        ];
        bool decoy = false;
        // A probe (decoy) run makes the same fresh lookup and discards its
        // answer, so a decoy costs what a real subject costs here.
        if (catalog is not null)
        {
            DecoyLookup lookup = await catalog.FindAccountKeyFreshAsync(
                subjectKey,
                cancellationToken
            );
            if (lookup.Result == DecoyLookupResult.Unavailable)
            {
                throw new InvalidOperationException(
                    DetectionErrors.DecoyCheckUnavailable
                );
            }
            decoy = !probe && lookup.Result == DecoyLookupResult.Decoy;
        }
        var run = new Run(subjectKey, decoy, probe);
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
        List<string> tags = new(TagChunk);
        for (long bucket = first; bucket <= last; bucket += step)
        {
            SubjectTags.AddAll(tags, crypto, subjectKey, bucket);
            if (
                tags.Count + SubjectTags.PerBucket > TagChunk
                || bucket + step > last
            )
            {
                await EraseSignalsAsync(
                    context,
                    [.. tags],
                    run,
                    cancellationToken
                );
                tags.Clear();
            }
        }
        if (actors.Length > 0)
        {
            await RedactActorsAsync(
                context,
                first,
                [.. actors, subjectKey],
                run,
                cancellationToken
            );
        }
        return new(run.Deleted, run.Redacted, run.Deliveries, run.Unreadable);
    }

    private async Task EraseSignalsAsync(
        TContext context,
        string[] tags,
        Run run,
        CancellationToken cancellationToken
    )
    {
        Guid after = Guid.Empty;
        bool started = false;
        while (true)
        {
            Guid from = after;
            bool paged = started;
            SecuritySignalRecord[] rows = await context
                .Set<SecuritySignalRecord>()
                .AsNoTracking()
                .Where(row =>
                    tags.Contains(row.SubjectTag!)
                    && (!paged || row.Id.CompareTo(from) > 0)
                )
                .OrderBy(row => row.Id)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            foreach (SecuritySignalRecord row in rows)
            {
                await EraseSignalAsync(context, row, run, cancellationToken);
            }
            if (rows.Length < Page)
            {
                return;
            }
            after = rows[^1].Id;
            started = true;
        }
    }

    private async Task EraseSignalAsync(
        TContext context,
        SecuritySignalRecord row,
        Run run,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (Decode(row) is not { } signal)
        {
            run.Unreadable++;
            return;
        }
        if (
            !string.Equals(
                signal.SubjectKey,
                run.SubjectKey,
                StringComparison.Ordinal
            )
        )
        {
            return;
        }
        string dedup = AlertKeys.Dedup(crypto, signal);
        string former = AlertKeys.FormerDedup(crypto, signal);
        var markers = await context
            .Set<SecurityAlertMarkerRecord>()
            .AsNoTracking()
            .Where(item => item.Key == dedup || item.Key == former)
            .Select(item => new
            {
                item.AlertId,
                item.WindowEndBucket,
                item.ExpiresBucket,
            })
            .ToArrayAsync(cancellationToken);
        foreach (var marker in markers)
        {
            if (marker.AlertId is not { } found || !run.Alerts.Add(found))
            {
                continue;
            }
            var window = new AlertWindow(
                marker.WindowEndBucket - AlertKeys.Window.Ticks,
                marker.ExpiresBucket
            );
            // The deliveries go first: once the signal is deleted or
            // re-sealed its dedup key can no longer be recomputed, so an
            // erasure that stops here is finished by calling it again.
            run.Deliveries += await EraseDeliveriesAsync(
                context,
                new Dictionary<Guid, AlertWindow> { [found] = window },
                run.Probe,
                cancellationToken
            );
        }
        if (run.Probe)
        {
            return;
        }
        Guid id = row.Id;
        if (!run.Decoy)
        {
            run.Deleted += await context
                .Set<SecuritySignalRecord>()
                .Where(item => item.Id == id)
                .ExecuteDeleteAsync(cancellationToken);
            return;
        }
        if (
            signal.SourcePartition is null
            && signal.Detail is null
            && signal.ActorKey is null
        )
        {
            return;
        }
        run.Redacted += await ResealAsync(
            context,
            row.Id,
            signal with
            {
                SourcePartition = null,
                Detail = null,
                ActorKey = null,
            },
            cancellationToken
        );
    }

    // Every signal inside the retention, by the HourBucket index and keyed
    // by Id; the subject's own rows are already gone or re-sealed.
    private async Task RedactActorsAsync(
        TContext context,
        long first,
        string[] actors,
        Run run,
        CancellationToken cancellationToken
    )
    {
        Guid after = Guid.Empty;
        bool started = false;
        while (true)
        {
            Guid from = after;
            bool paged = started;
            SecuritySignalRecord[] rows = await context
                .Set<SecuritySignalRecord>()
                .AsNoTracking()
                .Where(row =>
                    row.HourBucket >= first
                    && (!paged || row.Id.CompareTo(from) > 0)
                )
                .OrderBy(row => row.Id)
                .Take(Page)
                .ToArrayAsync(cancellationToken);
            foreach (SecuritySignalRecord row in rows)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (
                    Decode(row) is not { ActorKey: { } actor } signal
                    || !actors.Contains(actor, StringComparer.Ordinal)
                    || run.Probe
                )
                {
                    continue;
                }
                run.Redacted += await ResealAsync(
                    context,
                    row.Id,
                    signal with
                    {
                        ActorKey = null,
                    },
                    cancellationToken
                );
            }
            if (rows.Length < Page)
            {
                return;
            }
            after = rows[^1].Id;
            started = true;
        }
    }

    private SecuritySignal? Decode(SecuritySignalRecord row)
    {
        try
        {
            return signalCodec.Decode(
                crypto.Unseal(DetectionTableNames.Signals, row.Id, row.Sealed)
            );
        }
        catch (Exception error)
            when (error is CryptographicException or FormatException)
        {
            return null;
        }
    }

    private async Task<int> ResealAsync(
        TContext context,
        Guid id,
        SecuritySignal signal,
        CancellationToken cancellationToken
    )
    {
        byte[] resealed = crypto.Seal(
            DetectionTableNames.Signals,
            id,
            signalCodec.Encode(signal)
        );
        return await context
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
        bool probe,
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
            // Re-sealing keeps the filter and the order, so paging by
            // offset stays stable here.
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
                        probe,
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
        bool probe,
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
        if (probe || alert.SourceAddress is null && alert.Detail is null)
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

    private sealed class Run(string subjectKey, bool decoy, bool probe)
    {
        public string SubjectKey { get; } = subjectKey;
        public bool Decoy { get; } = decoy;
        public bool Probe { get; } = probe;

        // Alerts whose deliveries this call has already cleared.
        public HashSet<Guid> Alerts { get; } = [];
        public int Deleted { get; set; }
        public int Redacted { get; set; }
        public int Deliveries { get; set; }
        public int Unreadable { get; set; }

        public override string ToString() => "[signal erasure run]";
    }
}

// Signals deleted, signals re-sealed (decoy rows and other rows' actors),
// deliveries re-sealed and rows that failed to decrypt.
internal readonly record struct SignalErasureCounts(
    int Deleted,
    int Redacted,
    int Deliveries,
    int Unreadable
);
