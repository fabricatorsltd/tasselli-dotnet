using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Notifications;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Mailing;

// The store of the token source and of the flow.
internal sealed class EfMailboxGrantStore(
    ConsentStore<MailboxGrantRecord, MailboxRevocationRecord> store
) : IMailboxGrantStore
{
    public async Task<MailboxGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) =>
        await store.FindAsync(connectionId, databaseIndex, cancellationToken)
            is { } row
            ? Read(row, databaseIndex)
            : null;

    public Task<bool> TryRenewAsync(
        MailboxGrant grant,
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
        MailboxGrant grant,
        DateTimeOffset endedAt,
        CancellationToken cancellationToken
    ) => store.TryEndAsync(grant, endedAt, cancellationToken);

    public override string ToString() => "[mailbox grant store]";

    internal static MailboxGrant Read(MailboxGrantRecord row, short? index) =>
        new(
            row.ConnectionId,
            index,
            row.Version,
            row.ProviderId,
            row.SubjectKey,
            row.Capabilities,
            row.LargeMessages,
            new(row.RenewedUtcTicks, TimeSpan.Zero),
            row.EndedUtcTicks is { } ended ? new(ended, TimeSpan.Zero) : null,
            row.ProtectedPayload
        );
}

internal sealed class EfMailboxGrantWriter(
    ConsentWriter<MailboxGrantRecord, MailboxRevocationRecord> writer,
    ILogger<EfMailboxGrantWriter> logger
) : IMailboxGrantWriter
{
    public async Task SaveAsync(
        MailboxConsent consent,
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
                "Invalid mailbox consent.",
                nameof(consent)
            );
        }
        await writer.SaveAsync(
            consent.Grant,
            consent.Account,
            consent.StartedAt,
            row =>
            {
                row.Capabilities = consent.Grant.Capabilities;
                row.LargeMessages = consent.Grant.LargeMessages;
            },
            context,
            cancellationToken
        );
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

    public override string ToString() => "[mailbox grant writer]";
}
