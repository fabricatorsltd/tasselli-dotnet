using System.Collections.Immutable;
using System.Net.Mail;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Calendars;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal sealed record CalendarConsentState : ConsentState
{
    public CalendarCapability Capabilities { get; init; }

    internal static CalendarConsentState For(CalendarConsentRequest request) =>
        new()
        {
            ConnectionId = request.ConnectionId,
            DatabaseIndex = request.DatabaseIndex,
            ConnectionRevision = request.Revision,
            ReturnPath = request.ReturnPath,
            Capabilities = request.Capabilities,
        };
}

// What connecting calendars adds to the shared flow and renewal.
internal sealed partial class CalendarConsentFeature()
    : ConsentFeature<CalendarConsentState, CalendarGrant>(
        CalendarGrantSeal.Names,
        CalendarGrantSeal.Consents,
        new(
            CalendarMeter.Meter.CreateCounter<long>(
                "tasselli.calendars.flows",
                description: "Flows that connect calendars, by provider and outcome."
            ),
            CalendarMeter.Meter.CreateCounter<long>(
                "tasselli.calendars.renewals",
                description: "Renewals of connected calendars, by provider and outcome."
            ),
            CalendarMeter.Meter.CreateCounter<long>(
                "tasselli.calendars.consents_ended",
                description: "Consents of connected calendars that a renewal found ended, by provider."
            )
        )
    )
{
    public static CalendarConsentFeature Instance { get; } = new();

    public override Type Flow => typeof(CalendarConsentFlow);

    public override object Answer(string outcome) => new { calendar = outcome };

    public override ImmutableArray<string> Scopes(
        OidcProvider provider,
        CalendarConsentState state
    ) => CalendarScopes.For(provider.Profile, state.Capabilities);

    public override IConsentGrants<CalendarGrant> Grants(
        IServiceProvider services
    ) =>
        new CalendarConsentGrants(
            services.GetRequiredService<ICalendarGrantStore>()
        );

    // A consent opens every calendar of its account, so there is no other one.
    public override string? OtherTarget(
        ConsentSecret stored,
        CalendarConsentState state
    ) => null;

    public override async Task<ConsentCheck> CheckAsync(
        ConsentAgreement<CalendarConsentState> agreement,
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
        return
            MailAddress.TryCreate(address, out MailAddress? parsed)
            && parsed.Address == address
            ? new(null, address)
            : ConsentCheck.Refuse(step.Failed("missing"));
    }

    public override ConsentSecret Secret(
        ConsentAgreement<CalendarConsentState> agreement,
        string refreshToken
    ) =>
        new CalendarGrantSecret(
            agreement.Account,
            agreement.Provider.ClientId,
            agreement.Scopes,
            refreshToken
        );

    public override async Task<CalendarGrant?> CompleteAsync(
        ConsentAgreement<CalendarConsentState> agreement,
        ConsentToStore stored,
        CancellationToken cancellationToken
    )
    {
        CalendarConsentState state = agreement.State;
        var grant = new CalendarGrant(
            state.ConnectionId,
            state.DatabaseIndex,
            stored.Version,
            agreement.Provider.Id,
            stored.SubjectKey,
            state.Capabilities,
            stored.At,
            null,
            stored.ProtectedPayload
        );
        var consent = new CalendarConsent(
            state.ConnectionId,
            state.DatabaseIndex,
            state.ConnectionRevision,
            state.Subject(),
            agreement.Account,
            Provider(agreement.Provider),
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
            .Services.GetRequiredService<ICalendarConsentCompletion>()
            .CompleteAsync(consent, cancellationToken);
        return grant;
    }

    public override bool IsConflict(Exception error) =>
        error is CalendarConsentConflictException;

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

    internal static CalendarProvider Provider(OidcProvider provider) =>
        provider.Profile == OidcProviderProfile.Google
            ? CalendarProvider.Google
            : CalendarProvider.MicrosoftGraph;

    [LoggerMessage(
        Level = LogLevel.Warning,
        EventName = "LogFailed",
        Message = "Calendars at {ProviderId} were not connected: {Step}, {Reason}."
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
        Message = "The consent of calendars at {ProviderId} ended: {Error}. The person has to connect them again."
    )]
    private static partial void LogEndedCore(
        ILogger logger,
        string providerId,
        string? error
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        EventName = "LogNotStored",
        Message = "The renewed consent of calendars at {ProviderId} was not stored ({ErrorType}); the stored one stays in use."
    )]
    private static partial void LogNotStoredCore(
        ILogger logger,
        string providerId,
        string errorType
    );
}

internal sealed class CalendarConsentGrants(ICalendarGrantStore store)
    : IConsentGrants<CalendarGrant>
{
    public Task<CalendarGrant?> FindAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken
    ) => store.FindAsync(connectionId, databaseIndex, cancellationToken);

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
}
