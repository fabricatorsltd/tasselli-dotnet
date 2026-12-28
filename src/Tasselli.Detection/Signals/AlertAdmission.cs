using System.Collections.Immutable;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Detection.Signals;

// A deduplication or cap marker, as the ledger stores it.
internal readonly record struct MarkerSpec(
    string Key,
    long WindowEndBucket,
    long ExpiresBucket,
    Guid? DrillRunId
)
{
    public override string ToString() => "[marker spec]";
}

// The marker operations admission needs, implemented over the detection
// database by the store. One ledger serves one flush attempt.
internal interface IMarkerLedger
{
    // Counts one more hit on an existing dedup marker and returns its alert
    // id, or null when the key is new.
    Task<Guid?> HitAsync(string key, CancellationToken cancellationToken);

    // Inserts the marker of a new alert: Count 1, already delivered once.
    Task CreateAsync(
        MarkerSpec marker,
        Guid alertId,
        CancellationToken cancellationToken
    );

    // Takes one unit of every counter, or none: returns -1 when all were
    // below their limit, else the index of the first that was full (nothing
    // is taken then). Counted in memory for the flush and written by the
    // ledger's own flush, so a refusal costs no round trip.
    Task<int> TryTakeAsync(
        IReadOnlyList<CapTake> takes,
        CancellationToken cancellationToken
    );
}

// One counter of a TryTakeAsync and its limit.
internal readonly record struct CapTake(MarkerSpec Marker, int Limit)
{
    public override string ToString() => "[cap take]";
}

// An alert admission let through and the sinks it goes to.
internal sealed record AdmittedAlert(
    SecurityAlert Alert,
    ImmutableArray<string> Sinks
)
{
    public override string ToString() => "[admitted alert]";
}

// What admission decided for one signal or update. Suppressed names the cap
// class that refused it (counted by the store).
internal readonly record struct Admission(
    AdmittedAlert? Alert,
    string? Suppressed,
    bool Duplicate
)
{
    public override string ToString() => "[admission]";
}

// The marker keys, shared by admission and the eraser. Dedup windows are
// whole hours of the signal's own time, so the key of a stored signal can be
// recomputed from its decoded body.
internal static class AlertKeys
{
    public static readonly TimeSpan Window = TimeSpan.FromHours(1);

    public static long HourStart(long utcTicks) =>
        utcTicks - utcTicks % TimeSpan.TicksPerHour;

    // Absent parts are null, which MarkerKey keeps apart from an empty text.
    // The severity is a part, so a signal more severe than the first of the
    // hour raises an alert of its own. The subject is one only where nothing
    // else tells two signals apart.
    public static string Dedup(IDetectionCrypto crypto, SecuritySignal signal)
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(signal);
        return crypto.MarkerKey(
            "dedup",
            [
                signal.Rule,
                signal.PlacementKey!,
                signal.SourcePartition!,
                signal.DrillRunId?.ToString("N")!,
                signal.DecoyEntryId?.ToString("N")!,
                signal.Severity.ToString(),
                NamesSubjectOnly(signal) ? signal.SubjectKey! : null!,
            ],
            HourStart(signal.OccurredAt.UtcTicks)
        );
    }

    public static bool NamesSubjectOnly(SecuritySignal signal) =>
        signal.PlacementKey is null
        && signal.SourcePartition is null
        && signal.DecoyEntryId is null
        && signal.SubjectKey is not null;

    // The key without the severity, for the eraser only: a marker that has it
    // leads to its deliveries too.
    public static string FormerDedup(
        IDetectionCrypto crypto,
        SecuritySignal signal
    )
    {
        ArgumentNullException.ThrowIfNull(crypto);
        ArgumentNullException.ThrowIfNull(signal);
        return crypto.MarkerKey(
            "dedup",
            [
                signal.Rule,
                signal.PlacementKey!,
                signal.SourcePartition!,
                signal.DrillRunId?.ToString("N")!,
                signal.DecoyEntryId?.ToString("N")!,
            ],
            HourStart(signal.OccurredAt.UtcTicks)
        );
    }
}

// Steps 2 and 3 of the signal path (design 7.2): deduplication, the caps and
// the routing of what remains. Counters are taken in order and given back
// when a later cap refuses, so a refused signal consumes no quota. A drill
// signal touches only its run's counter and never a production one. An alert
// over a cap is not created; one tasselli.alerts.suppressed summary per hour and
// severity (per decoy for the decoy cap, tasselli.drill.cap per run) stands for
// it and is itself a dedup marker, so its growth reaches the sinks as an
// update alert.
internal sealed class AlertAdmission(
    IDetectionCrypto crypto,
    ISecurityAlertRouter router,
    IEnumerable<ISecurityAlertSink> sinks,
    IOptions<DetectionOptions> options,
    ILogger<AlertAdmission> logger
)
{
    // A marker outlives its window by at least this much.
    internal static readonly TimeSpan MinimumMarkerRetention =
        TimeSpan.FromDays(1);

    private const string SourceClass = "source";
    private const string PlacementClass = "placement";
    private const string DecoyClass = "decoy";
    private const string SubjectClass = "subject";
    private const string SubjectUpdateClass = "subject-update";
    private const string SeverityClass = "severity";
    private const string DrillClass = "drill";

    // Decides one signal. now is the flush time: caps count the hour in
    // which the alert is raised, dedup counts the hour of the signal.
    public async Task<Admission> AdmitAsync(
        SecuritySignal signal,
        IMarkerLedger ledger,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(signal);
        ArgumentNullException.ThrowIfNull(ledger);
        string dedup = AlertKeys.Dedup(crypto, signal);
        if (await ledger.HitAsync(dedup, cancellationToken) is not null)
        {
            return new Admission(null, null, true);
        }
        long hour = AlertKeys.HourStart(now.UtcTicks);
        if (!Exempt(signal.Rule))
        {
            string? blocked = await TakeAsync(
                CapsFor(signal, options.Value),
                signal.Severity,
                hour,
                signal.Drill ? signal.DrillRunId : null,
                ledger,
                cancellationToken
            );
            if (blocked is not null)
            {
                return await SuppressAsync(
                    new Suppression(
                        signal.Severity,
                        blocked,
                        signal.Drill,
                        signal.DrillRunId,
                        signal.PlacementKey,
                        signal.DecoyEntryId
                    ),
                    hour,
                    now,
                    ledger,
                    cancellationToken
                );
            }
        }
        var alert = new SecurityAlert(
            Guid.NewGuid(),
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
            Drill = signal.Drill,
            DrillRunId = signal.DrillRunId,
        };
        long windowEnd =
            AlertKeys.HourStart(signal.OccurredAt.UtcTicks)
            + AlertKeys.Window.Ticks;
        await ledger.CreateAsync(
            Marker(dedup, windowEnd, hour, signal.DrillRunId),
            alert.Id,
            cancellationToken
        );
        return new Admission(
            await RouteAsync(alert, cancellationToken),
            null,
            false
        );
    }

    // Decides an update alert at window close. It is exempt from the source
    // and decoy caps (it adds no source) and counts against the severity,
    // placement and subject update caps; a drill update counts against its run's cap.
    public async Task<Admission> AdmitUpdateAsync(
        SecurityAlert update,
        IMarkerLedger ledger,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(update);
        ArgumentNullException.ThrowIfNull(ledger);
        long hour = AlertKeys.HourStart(now.UtcTicks);
        if (!Exempt(update.Rule))
        {
            IEnumerable<Cap> caps = update.Drill
                ? DrillCaps(update.DrillRunId, options.Value)
                : UpdateCaps(update, options.Value);
            string? blocked = await TakeAsync(
                caps,
                update.Severity,
                hour,
                update.Drill ? update.DrillRunId : null,
                ledger,
                cancellationToken
            );
            if (blocked is not null)
            {
                return await SuppressAsync(
                    new Suppression(
                        update.Severity,
                        blocked,
                        update.Drill,
                        update.DrillRunId,
                        null,
                        null
                    ),
                    hour,
                    now,
                    ledger,
                    cancellationToken
                );
            }
        }
        return new Admission(
            await RouteAsync(update, cancellationToken),
            null,
            false
        );
    }

    // Per-severity hourly caps (design 7.2). Info has the Low limit and its own counter.
    internal static int SeverityCap(SecuritySeverity severity) =>
        severity switch
        {
            SecuritySeverity.Info or SecuritySeverity.Low => 60,
            SecuritySeverity.Medium => 120,
            _ => 200,
        };

    // The alerts of one rule for signals that name only a subject. Each account
    // raises its own, and no other cap holds them: with a tenth of the severity
    // a few rules never fill it.
    internal static int SubjectCap(SecuritySeverity severity) =>
        SeverityCap(severity) / 10;

    private static bool Exempt(string rule) =>
        rule is SecurityRules.AlertsSuppressed or SecurityRules.DrillCap;

    // A marker must outlive every delivery row of its alert, because the
    // eraser and the update alert reach those rows only through it: the
    // later of its window end and the end of the hour it was created in
    // (a signal with an old time), plus the longer of a day and the delivery
    // age limit.
    private MarkerSpec Marker(
        string key,
        long windowEnd,
        long currentHour,
        Guid? run
    )
    {
        TimeSpan retention = options.Value.MaxDeliveryAge + AlertKeys.Window;
        if (retention < MinimumMarkerRetention)
        {
            retention = MinimumMarkerRetention;
        }
        long basis = Math.Max(windowEnd, currentHour + AlertKeys.Window.Ticks);
        return new MarkerSpec(key, windowEnd, basis + retention.Ticks, run);
    }

    private static IEnumerable<Cap> CapsFor(
        SecuritySignal signal,
        DetectionOptions settings
    )
    {
        if (signal.Drill)
        {
            return DrillCaps(signal.DrillRunId, settings);
        }
        List<Cap> caps = [];
        if (!string.IsNullOrEmpty(signal.SourcePartition))
        {
            caps.Add(
                new Cap(
                    SourceClass,
                    signal.SourcePartition,
                    settings.MaxAlertsPerSourcePerHour
                )
            );
        }
        if (!string.IsNullOrEmpty(signal.PlacementKey))
        {
            caps.Add(
                new Cap(
                    PlacementClass,
                    signal.PlacementKey,
                    settings.MaxAlertsPerPlacementPerHour
                )
            );
        }
        if (signal.DecoyEntryId is { } decoy)
        {
            caps.Add(
                new Cap(
                    DecoyClass,
                    decoy.ToString("N"),
                    settings.MaxSourcesPerDecoyPerHour
                )
            );
        }
        if (AlertKeys.NamesSubjectOnly(signal))
        {
            caps.Add(
                new Cap(SubjectClass, signal.Rule, SubjectCap(signal.Severity))
            );
        }
        caps.Add(new Cap(SeverityClass, null, SeverityCap(signal.Severity)));
        return caps;
    }

    private static IEnumerable<Cap> UpdateCaps(
        SecurityAlert update,
        DetectionOptions settings
    )
    {
        if (!string.IsNullOrEmpty(update.PlacementKey))
        {
            yield return new Cap(
                PlacementClass,
                update.PlacementKey,
                settings.MaxAlertsPerPlacementPerHour
            );
        }
        // An alert does not say that its signal named only a subject. The
        // updates have a counter of their own: they close in the next hour, and
        // would take the share of its new alerts.
        if (update.PlacementKey is null && update.SourceAddress is null)
        {
            yield return new Cap(
                SubjectUpdateClass,
                update.Rule,
                SubjectCap(update.Severity)
            );
        }
        yield return new Cap(SeverityClass, null, SeverityCap(update.Severity));
    }

    private static IEnumerable<Cap> DrillCaps(
        Guid? run,
        DetectionOptions settings
    )
    {
        yield return new Cap(
            DrillClass,
            run?.ToString("N"),
            settings.MaxDrillAlertsPerRun
        );
    }

    // Takes every counter or none; returns the class that refused.
    private async Task<string?> TakeAsync(
        IEnumerable<Cap> caps,
        SecuritySeverity severity,
        long hour,
        Guid? drillRun,
        IMarkerLedger ledger,
        CancellationToken cancellationToken
    )
    {
        long windowEnd = hour + AlertKeys.Window.Ticks;
        Cap[] list = [.. caps];
        var takes = new CapTake[list.Length];
        for (int i = 0; i < list.Length; i++)
        {
            Cap cap = list[i];
            // Source, placement, decoy and subject counters are per severity, so a
            // flood of one severity never spends another's quota.
            // A drill run's counter has no hour: the cap is per run.
            string key =
                cap.Class == DrillClass
                    ? crypto.MarkerKey("cap", [cap.Class, cap.Value!], 0)
                    : crypto.MarkerKey(
                        "cap",
                        [cap.Class, severity.ToString(), cap.Value!],
                        hour
                    );
            takes[i] = new CapTake(
                Marker(key, windowEnd, hour, drillRun),
                cap.Limit
            );
        }
        int refused = await ledger.TryTakeAsync(takes, cancellationToken);
        return refused < 0 ? null : list[refused].Class;
    }

    // The first suppression of an hour creates the summary alert; later ones
    // only count on its marker.
    private async Task<Admission> SuppressAsync(
        Suppression suppression,
        long hour,
        DateTimeOffset now,
        IMarkerLedger ledger,
        CancellationToken cancellationToken
    )
    {
        string rule = suppression.Drill
            ? SecurityRules.DrillCap
            : SecurityRules.AlertsSuppressed;
        SecuritySeverity severity = suppression.Drill
            ? SecuritySeverity.Low
            : suppression.Severity;
        bool perDecoy = suppression.Class == DecoyClass;
        string key = crypto.MarkerKey(
            "suppressed",
            [
                rule,
                severity.ToString(),
                perDecoy ? suppression.Decoy?.ToString("N")! : null!,
                suppression.Run?.ToString("N")!,
            ],
            hour
        );
        if (await ledger.HitAsync(key, cancellationToken) is not null)
        {
            return new Admission(null, suppression.Class, false);
        }
        var summary = new SecurityAlert(
            Guid.NewGuid(),
            rule,
            severity,
            now,
            now,
            1
        )
        {
            PlacementKey = perDecoy ? suppression.Placement : null,
            Detail = "cap:" + suppression.Class,
            Drill = suppression.Drill,
            DrillRunId = suppression.Run,
        };
        await ledger.CreateAsync(
            Marker(key, hour + AlertKeys.Window.Ticks, hour, suppression.Run),
            summary.Id,
            cancellationToken
        );
        return new Admission(
            await RouteAsync(summary, cancellationToken),
            suppression.Class,
            false
        );
    }

    // The router runs inside the flush transaction; a router that throws
    // sends the alert to every sink instead of losing it.
    private async Task<AdmittedAlert?> RouteAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    )
    {
        ImmutableArray<string> names;
        try
        {
            names = await router.RouteAsync(alert, cancellationToken);
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            logger.LogError(
                "The alert router failed with {ErrorType}; routing to every sink.",
                error.GetType().Name
            );
            names = [.. sinks.Select(sink => sink.Name)];
        }
        ImmutableArray<string> routed =
        [
            .. (names.IsDefault ? [] : names)
                .Where(name => name is { Length: > 0 and <= 64 })
                .Distinct(StringComparer.Ordinal),
        ];
        return new AdmittedAlert(alert, routed);
    }

    private readonly record struct Cap(string Class, string? Value, int Limit)
    {
        public override string ToString() => "[cap]";
    }

    private readonly record struct Suppression(
        SecuritySeverity Severity,
        string Class,
        bool Drill,
        Guid? Run,
        string? Placement,
        Guid? Decoy
    )
    {
        public override string ToString() => "[suppression]";
    }
}
