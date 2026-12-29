using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Application.Recovery;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Calendars;

// What the stored consents of calendars add to the shared ones.
internal sealed class CalendarGrantStorage()
    : ConsentStorage<CalendarGrantRecord, CalendarRevocationRecord>(
        CalendarGrantSeal.Names,
        CalendarGrantSeal.Consents,
        CalendarMeter.Meter.CreateCounter<long>(
            "tasselli.calendars.revocations",
            description: "Tries to end the consent of disconnected calendars at their provider, by provider and outcome."
        ),
        "Tasselli.Infrastructure.Calendars.CalendarGrant"
    )
{
    public static CalendarGrantStorage Instance { get; } = new();

    public override TimeSpan? RenewIdleAfter(IServiceProvider services) =>
        services
            .GetRequiredService<IOptions<CalendarGrantStoreOptions>>()
            .Value.RenewIdleAfter;

    public override ConsentIdleRenewal<CalendarGrantRecord> Renewal(
        IServiceProvider services
    )
    {
        ICalendarConnectionAuthority authority =
            services.GetRequiredService<ICalendarConnectionAuthority>();
        ICalendarGrantRenewal renewal =
            services.GetRequiredService<ICalendarGrantRenewal>();
        return async (row, index, cancellationToken) =>
        {
            foreach (
                CalendarCapability capability in CalendarCapabilities.Each(
                    row.Capabilities
                )
            )
            {
                if (
                    await authority.ResolveAsync(
                        row.ConnectionId,
                        index,
                        capability,
                        cancellationToken
                    )
                    is not null
                )
                {
                    await renewal.RenewAsync(
                        EfCalendarGrantStore.Read(row, index),
                        cancellationToken
                    );
                    return;
                }
            }
        };
    }

    public override string? RenewalFailure(Exception error) =>
        error switch
        {
            CalendarException
            {
                Failure: CalendarFailure.AuthenticationRequired
            } => null,
            CalendarException known => known.Failure.ToString(),
            _ => error.GetType().Name,
        };

    public override Exception Conflict() =>
        new CalendarConsentConflictException();

    public override string? Disconnected(RecoveryEvent item) =>
        (item as CalendarDisconnected)?.ConnectionId;

    protected override Task ReportAsync(
        IServiceProvider services,
        ConsentChange change,
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        services.GetService<ICalendarGrantObserver>() is { } observer
            ? observer.OnChangedAsync(
                new(
                    change.ConnectionId,
                    change.DatabaseIndex,
                    change.ProviderId,
                    (CalendarGrantOutcome)change.Outcome
                ),
                context,
                cancellationToken
            )
            : Task.CompletedTask;
}

internal sealed class CalendarGrantWorker(
    ConsentDatabases<CalendarGrantRecord, CalendarRevocationRecord> databases,
    ConsentPass<CalendarGrantRecord, CalendarRevocationRecord> pass,
    TimeProvider clock,
    ILogger<CalendarGrantWorker> logger
)
    : ConsentWorker<CalendarGrantRecord, CalendarRevocationRecord>(
        CalendarGrantStorage.Instance,
        databases,
        pass,
        clock,
        logger
    );
