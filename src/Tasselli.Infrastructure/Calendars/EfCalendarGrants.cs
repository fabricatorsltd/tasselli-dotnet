using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Calendars;

// The store of the token source and of the flow.
internal sealed class EfCalendarGrantStore(
    ConsentStore<CalendarGrantRecord, CalendarRevocationRecord> store
) : ICalendarGrantStore
{
    public async Task<CalendarGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) =>
        await store.FindAsync(connectionId, databaseIndex, cancellationToken)
            is { } row
            ? Read(row, databaseIndex)
            : null;

    public Task<bool> TryRenewAsync(
        CalendarGrant grant,
        string protectedPayload,
        DateTimeOffset renewedAt,
        CancellationToken cancellationToken
    ) =>
        store.TryRenewAsync(
            grant,
            protectedPayload,
            renewedAt,
            cancellationToken
        );

    public Task<bool> TryEndAsync(
        CalendarGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    ) => store.TryEndAsync(grant, endedAt, cancellationToken);

    public override string ToString() => "[calendar grant store]";

    internal static CalendarGrant Read(CalendarGrantRecord row, short? index) =>
        new(
            row.ConnectionId,
            index,
            row.Version,
            row.ProviderId,
            row.SubjectKey,
            row.Capabilities,
            new(row.RenewedUtcTicks, TimeSpan.Zero),
            row.EndedUtcTicks is { } ended ? new(ended, TimeSpan.Zero) : null,
            row.ProtectedPayload
        );
}

internal sealed class EfCalendarGrantWriter(
    ConsentWriter<CalendarGrantRecord, CalendarRevocationRecord> writer,
    ILogger<EfCalendarGrantWriter> logger
) : ICalendarGrantWriter
{
    public async Task SaveAsync(
        CalendarConsent consent,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(consent);
        ArgumentNullException.ThrowIfNull(context);
        // The erasure finds the consent by the key of the person.
        if (
            !consent.IsValid()
            || consent.Grant.SubjectKey
                != InboxRealtimeGroups.SubjectKey(consent.Subject)
        )
        {
            throw new ArgumentException(
                "Invalid calendar consent.",
                nameof(consent)
            );
        }
        CalendarGrantRecord saved = null!;
        await writer.SaveAsync(
            consent.Grant,
            consent.Account,
            consent.StartedAt,
            row =>
            {
                row.Capabilities = consent.Grant.Capabilities;
                saved = row;
            },
            context,
            cancellationToken
        );
        await FollowPersonAsync(saved, context, cancellationToken);
    }

    public Task<bool> DisconnectAsync(
        string connectionId,
        DbContext context,
        bool revokeAtProvider = true,
        CancellationToken cancellationToken = default
    ) =>
        writer.DisconnectAsync(
            connectionId,
            context,
            revokeAtProvider,
            logger,
            cancellationToken
        );

    public override string ToString() => "[calendar grant writer]";

    // Another person can connect the same account. The calendar goes on with
    // them, and the erasure of the one before must not take it. The version
    // stays, or a creation in progress would lose its place.
    private static async Task FollowPersonAsync(
        CalendarGrantRecord grant,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        if (
            await context
                .Set<CalendarPublicationRecord>()
                .AsTracking()
                .SingleOrDefaultAsync(
                    row => row.KeyHash == grant.KeyHash,
                    cancellationToken
                )
                is { } row
            && row.AccountHash == grant.AccountHash
            && row.SubjectKey != grant.SubjectKey
        )
        {
            row.SubjectKey = grant.SubjectKey!;
            // By hand for a host that turned the detection of changes off.
            context.Entry(row).Property(value => value.SubjectKey).IsModified =
                true;
        }
    }
}
