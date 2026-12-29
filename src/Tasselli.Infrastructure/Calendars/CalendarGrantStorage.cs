using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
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

    // The calendars that Tasselli created.
    public override ImmutableArray<Type> MoreRecords =>
        [typeof(CalendarPublicationRecord)];

    public override string MoreTable => CalendarPublicationConfiguration.Table;

    public override Task<int> EraseMoreAsync(
        DbContext context,
        string subject,
        CancellationToken cancellationToken
    ) =>
        context
            .Set<CalendarPublicationRecord>()
            .Where(row => row.SubjectKey == subject)
            .ExecuteDeleteAsync(cancellationToken);

    public override Task<long> DeleteMoreAsync(
        RecoveryContext recovery,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        DbSet<CalendarPublicationRecord> rows =
            context.Set<CalendarPublicationRecord>();
        return RecoveryWork.PagesAsync(
            recovery,
            token => rows.LongCountAsync(token),
            (size, token) =>
                rows.OrderBy(row => row.KeyHash)
                    .Select(row => row.KeyHash)
                    .Take(size)
                    .ToArrayAsync(token),
            (keys, token) =>
                rows.Where(row => keys.Contains(row.KeyHash))
                    .ExecuteDeleteAsync(token),
            cancellationToken
        );
    }

    // Nothing matches the account hashes of another key, and a row is written
    // only under a key that is stored: what is there now is of a lost one. The
    // key goes first, so a node that comes second deletes nothing.
    public override Task SaveKeyAsync(
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        context
            .Database.CreateExecutionStrategy()
            .ExecuteAsync(async () =>
            {
                await using IDbContextTransaction transaction =
                    await context.Database.BeginTransactionAsync(
                        cancellationToken
                    );
                await context.SaveChangesAsync(
                    acceptAllChangesOnSuccess: false,
                    cancellationToken
                );
                await context
                    .Set<CalendarPublicationRecord>()
                    .ExecuteDeleteAsync(cancellationToken);
                await transaction.CommitAsync(cancellationToken);
            });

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
