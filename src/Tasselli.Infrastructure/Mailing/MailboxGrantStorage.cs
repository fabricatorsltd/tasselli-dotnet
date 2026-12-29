using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Infrastructure.Consents;

namespace Tasselli.Infrastructure.Mailing;

// What the stored consents of mailboxes add to the shared ones.
internal sealed class MailboxGrantStorage()
    : ConsentStorage<MailboxGrantRecord, MailboxRevocationRecord>(
        MailboxGrantSeal.Names,
        MailboxGrantSeal.Consents,
        MailTelemetry.Meter.CreateCounter<long>(
            "tasselli.mail.mailbox.revocations",
            description: "Tries to end the consent of a disconnected mailbox at its provider, by provider and outcome."
        ),
        "Tasselli.Infrastructure.Mailing.MailboxGrant"
    )
{
    public static MailboxGrantStorage Instance { get; } = new();

    public override TimeSpan? RenewIdleAfter(IServiceProvider services) =>
        services
            .GetRequiredService<IOptions<MailboxGrantStoreOptions>>()
            .Value.RenewIdleAfter;

    public override ConsentIdleRenewal<MailboxGrantRecord> Renewal(
        IServiceProvider services
    )
    {
        IMailConnectionAuthority authority =
            services.GetRequiredService<IMailConnectionAuthority>();
        IMailboxGrantRenewal renewal =
            services.GetRequiredService<IMailboxGrantRenewal>();
        return async (row, index, cancellationToken) =>
        {
            foreach (
                MailCapability capability in MailboxCapabilities.Each(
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
                        EfMailboxGrantStore.Read(row, index),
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
            MailSubmissionException
            {
                Failure: MailFailure.AuthenticationRequired
            } => null,
            MailSubmissionException known => known.Failure.ToString(),
            _ => error.GetType().Name,
        };

    public override Exception Conflict() =>
        new MailboxConsentConflictException();

    public override string? Disconnected(RecoveryEvent item) =>
        (item as MailboxDisconnected)?.ConnectionId;

    protected override Task ReportAsync(
        IServiceProvider services,
        ConsentChange change,
        DbContext context,
        CancellationToken cancellationToken
    ) =>
        services.GetService<IMailboxGrantObserver>() is { } observer
            ? observer.OnChangedAsync(
                new(
                    change.ConnectionId,
                    change.DatabaseIndex,
                    change.ProviderId,
                    (MailboxGrantOutcome)change.Outcome
                ),
                context,
                cancellationToken
            )
            : Task.CompletedTask;
}

internal sealed class MailboxGrantWorker(
    ConsentDatabases<MailboxGrantRecord, MailboxRevocationRecord> databases,
    ConsentPass<MailboxGrantRecord, MailboxRevocationRecord> pass,
    TimeProvider clock,
    ILogger<MailboxGrantWorker> logger
)
    : ConsentWorker<MailboxGrantRecord, MailboxRevocationRecord>(
        MailboxGrantStorage.Instance,
        databases,
        pass,
        clock,
        logger
    );
