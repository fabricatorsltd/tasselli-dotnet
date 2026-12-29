using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using System.Net.Mail;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal sealed record MailboxConsentState : ConsentState
{
    public MailCapability Capabilities { get; init; }
    public bool LargeMessages { get; init; }

    // Null for the mailbox of the account.
    public string? SharedMailbox { get; init; }

    // Cursors and keys of the reader compare the mailbox exactly.
    [SuppressMessage(
        "Globalization",
        "CA1308:Normalize strings to uppercase",
        Justification = "An address is written in lowercase."
    )]
    internal static MailboxConsentState For(MailboxConsentRequest request) =>
        new()
        {
            ConnectionId = request.ConnectionId,
            DatabaseIndex = request.DatabaseIndex,
            ConnectionRevision = request.ConnectionRevision,
            ReturnPath = request.ReturnPath,
            Capabilities = request.Capabilities,
            LargeMessages =
                request.LargeMessages
                && request.Capabilities.HasFlag(MailCapability.Send),
            SharedMailbox = request.SharedMailbox?.ToLowerInvariant(),
        };
}

// What connecting a mailbox adds to the shared flow and renewal.
internal sealed partial class MailboxConsentFeature()
    : ConsentFeature<MailboxConsentState, MailboxGrant>(
        MailboxGrantSeal.Names,
        MailboxGrantSeal.Consents,
        new(
            MailTelemetry.Meter.CreateCounter<long>(
                "tasselli.mail.mailbox.flows",
                description: "Flows that connect a mailbox, by provider and outcome."
            ),
            MailTelemetry.Meter.CreateCounter<long>(
                "tasselli.mail.mailbox.renewals",
                description: "Renewals of connected mailboxes, by provider and outcome."
            ),
            MailTelemetry.Meter.CreateCounter<long>(
                "tasselli.mail.mailbox.consents_ended",
                description: "Consents of connected mailboxes that a renewal found ended, by provider."
            )
        )
    )
{
    private const string OtherMailbox = "other-mailbox";

    public static MailboxConsentFeature Instance { get; } = new();

    public override Type Flow => typeof(MailboxConsentFlow);

    public override object Answer(string outcome) => new { mailbox = outcome };

    public override ImmutableArray<string> Scopes(
        OidcProvider provider,
        MailboxConsentState state
    ) =>
        MailboxScopes.For(
            provider.Profile,
            state.Capabilities,
            state.LargeMessages,
            state.SharedMailbox is not null
        );

    public override IConsentGrants<MailboxGrant> Grants(
        IServiceProvider services
    ) =>
        new MailboxConsentGrants(
            services.GetRequiredService<IMailboxGrantStore>()
        );

    // The host's cursors, folders and queued mail belong to the mailbox it had.
    public override string? OtherTarget(
        ConsentSecret stored,
        MailboxConsentState state
    ) =>
        ((MailboxGrantSecret)stored).IsSameMailbox(state.SharedMailbox)
            ? null
            : OtherMailbox;

    public override async Task<ConsentCheck> CheckAsync(
        ConsentAgreement<MailboxConsentState> agreement,
        ConsentStep step,
        CancellationToken cancellationToken
    )
    {
        (int? status, string? address) = await ConsentAddress.FindAsync(
            agreement,
            cancellationToken
        );
        if (status != 200)
        {
            return ConsentCheck.Refuse(step.Unanswered(status));
        }
        if (agreement.State.SharedMailbox is { } shared)
        {
            if (address is null)
            {
                return ConsentCheck.Refuse(step.Failed("missing"));
            }
            if (
                await RefuseAccessAsync(
                    agreement,
                    shared,
                    step,
                    cancellationToken
                ) is
                { } refused
            )
            {
                return ConsentCheck.Refuse(refused);
            }
            address = shared;
        }
        return
            MailAddress.TryCreate(address, out MailAddress? parsed)
            && parsed.Address == address
            ? new(null, address)
            : ConsentCheck.Refuse(step.Failed("missing"));
    }

    public override ConsentSecret Secret(
        ConsentAgreement<MailboxConsentState> agreement,
        string refreshToken
    ) =>
        new MailboxGrantSecret(
            agreement.Account,
            agreement.Provider.ClientId,
            agreement.Scopes,
            refreshToken,
            agreement.State.SharedMailbox
        );

    public override async Task<MailboxGrant?> CompleteAsync(
        ConsentAgreement<MailboxConsentState> agreement,
        ConsentToStore stored,
        CancellationToken cancellationToken
    )
    {
        MailboxConsentState state = agreement.State;
        bool google = agreement.Provider.Profile == OidcProviderProfile.Google;
        var grant = new MailboxGrant(
            state.ConnectionId,
            state.DatabaseIndex,
            stored.Version,
            agreement.Provider.Id,
            stored.SubjectKey,
            state.Capabilities,
            state.LargeMessages,
            stored.At,
            null,
            stored.ProtectedPayload
        );
        var consent = new MailboxConsent(
            state.ConnectionId,
            state.DatabaseIndex,
            state.ConnectionRevision,
            state.Subject(),
            agreement.Account,
            google ? MailProvider.Gmail : MailProvider.MicrosoftGraph,
            google
                ? stored.Address
                : state.SharedMailbox ?? agreement.Account.Subject,
            stored.Address,
            state.Capabilities,
            state.StartedAt,
            grant
        );
        if (!consent.IsValid())
        {
            return null;
        }
        await agreement
            .Services.GetRequiredService<IMailboxConsentCompletion>()
            .CompleteAsync(consent, cancellationToken);
        return grant;
    }

    public override bool IsConflict(Exception error) =>
        error is MailboxConsentConflictException;

    public override void LogFailed(
        ILogger logger,
        string providerId,
        string step,
        string reason
    ) => LogFailedCore(logger, providerId, step, reason);

    public override void LogEnded(
        ILogger logger,
        string providerId,
        string? error
    ) => LogEndedCore(logger, providerId, error);

    public override void LogNotStored(
        ILogger logger,
        string providerId,
        string errorType
    ) => LogNotStoredCore(logger, providerId, errorType);

    // Null when the person can open the shared mailbox, or when nothing asked
    // for would let the token try.
    private static async Task<string?> RefuseAccessAsync(
        ConsentAgreement<MailboxConsentState> agreement,
        string sharedMailbox,
        ConsentStep step,
        CancellationToken cancellationToken
    )
    {
        if (
            !agreement.State.LargeMessages
            && !MailboxCapabilities.NeedReading(agreement.State.Capabilities)
        )
        {
            return null;
        }
        step.Name = "access";
        int? status = await SharedMailboxAccess.StatusAsync(
            agreement.Services.GetRequiredService<FixedRevocationTransport>(),
            agreement.RevealAccessToken(),
            sharedMailbox,
            cancellationToken
        );
        return status switch
        {
            200 => null,
            403 or 404 => ConsentOutcomes.NoAccess,
            _ => step.Unanswered(status),
        };
    }

    [LoggerMessage(
        Level = LogLevel.Warning,
        EventName = "LogFailed",
        Message = "A mailbox at {ProviderId} was not connected: {Step}, {Reason}."
    )]
    private static partial void LogFailedCore(
        ILogger logger,
        string providerId,
        string step,
        string reason
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        EventName = "LogEnded",
        Message = "The consent of a mailbox at {ProviderId} ended: {Error}. The person has to connect it again."
    )]
    private static partial void LogEndedCore(
        ILogger logger,
        string providerId,
        string? error
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        EventName = "LogNotStored",
        Message = "The renewed consent of a mailbox at {ProviderId} was not stored ({ErrorType}); the stored one stays in use."
    )]
    private static partial void LogNotStoredCore(
        ILogger logger,
        string providerId,
        string errorType
    );
}

internal sealed class MailboxConsentGrants(IMailboxGrantStore store)
    : IConsentGrants<MailboxGrant>
{
    public Task<MailboxGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) => store.FindAsync(connectionId, databaseIndex, cancellationToken);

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
}
