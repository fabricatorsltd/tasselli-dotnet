using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// Renews one grant. Several nodes may do it at once without a lock: neither
// provider ends a refresh token because it was used. A new one is stored only
// over the version that was read, so nothing of an older consent is written
// over a newer one.
internal sealed partial class MailboxGrantRenewal(
    MailboxProviders providers,
    MailboxTokenEndpoint endpoint,
    IMailboxGrantStore store,
    ISecretProtector protector,
    IServiceProvider services
) : IMailboxGrantRenewal
{
    private const string MicrosoftIssuer = "https://login.microsoftonline.com/";
    private const string MicrosoftVersion = "/v2.0";
    private static readonly TimeSpan TimeStoredEvery = TimeSpan.FromDays(1);

    private readonly TimeProvider _clock =
        services.GetRequiredService<TimeProvider>();
    private readonly ILogger _logger = services
        .GetService<ILoggerFactory>()
        ?.CreateLogger<MailboxGrantRenewal>()
        ?? (ILogger)NullLogger.Instance;

    public async Task<MailboxRenewal> RenewAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        cancellationToken.ThrowIfCancellationRequested();
        if (grant.EndedAt is not null)
        {
            throw Failed(MailFailure.AuthenticationRequired);
        }
        OidcProvider? provider = providers.Find(grant.ProviderId);
        string outcome = "unavailable";
        try
        {
            MailboxRenewal renewal = await RenewAsync(
                provider ?? throw NotConfigured(),
                grant,
                cancellationToken
            );
            outcome = "renewed";
            return renewal;
        }
        catch (MailSubmissionException error)
        {
            outcome = error.Failure switch
            {
                MailFailure.AuthenticationRequired => "ended",
                MailFailure.InvalidConfiguration => "refused",
                MailFailure.Throttled => "throttled",
                _ => "unavailable",
            };
            throw;
        }
        finally
        {
            MailboxGrantTelemetry.Renewed(provider?.Id, outcome);
        }
    }

    private async Task<MailboxRenewal> RenewAsync(
        OidcProvider provider,
        MailboxGrant grant,
        CancellationToken cancellationToken
    )
    {
        string secret = await PortAsync(
            () =>
                ProviderTokenRevocation.FixedSecretAsync(
                    services.GetService<IOidcClientSecretSource>(),
                    provider.Id,
                    provider.ClientId,
                    provider.ClientId,
                    cancellationToken
                ),
            cancellationToken
        );
        for (bool again = false; ; again = true)
        {
            MailboxGrantSecret consent = Open(grant);
            string tenant = Tenant(provider, grant, consent);
            MailboxTokenAnswer answer = await endpoint.PostAsync(
                provider,
                tenant,
                [
                    new("grant_type", "refresh_token"),
                    new("refresh_token", consent.RevealRefreshToken()),
                    new("scope", string.Join(' ', consent.Scopes)),
                ],
                secret,
                cancellationToken
            );
            if (!EndsConsent(provider, answer))
            {
                MailboxRenewal renewal = Read(
                    provider,
                    answer,
                    grant.Capabilities,
                    consent.SharedMailbox ?? consent.Account.Subject
                );
                await StoreAsync(grant, consent, answer, cancellationToken);
                return renewal;
            }
            if (!again)
            {
                MailboxGrant? current = await FindAsync(
                    grant,
                    cancellationToken
                );
                if (current is null or { EndedAt: not null })
                {
                    throw Refused(MailFailure.AuthenticationRequired, answer);
                }
                if (current.Version != grant.Version)
                {
                    // Another node or a new consent brought another token.
                    grant = current;
                    continue;
                }
            }
            throw await EndAsync(provider, grant, answer, cancellationToken);
        }
    }

    // Marks only the version whose token was refused.
    private async Task<MailSubmissionException> EndAsync(
        OidcProvider provider,
        MailboxGrant grant,
        MailboxTokenAnswer answer,
        CancellationToken cancellationToken
    )
    {
        if (
            await PortAsync(
                () =>
                    store.TryEndAsync(
                        grant,
                        _clock.GetUtcNow(),
                        cancellationToken
                    ),
                cancellationToken
            )
        )
        {
            MailboxGrantTelemetry.Ended(provider.Id);
            LogEnded(_logger, provider.Id, answer.Error);
            return Refused(MailFailure.AuthenticationRequired, answer);
        }
        // A consent that came in between holds: the next try uses it.
        return await FindAsync(grant, cancellationToken) is { EndedAt: null }
            ? Failed(MailFailure.Unavailable)
            : Refused(MailFailure.AuthenticationRequired, answer);
    }

    // The access token is good whatever happens here: a new refresh token that
    // is not stored is dropped, and the stored one still works.
    private async Task StoreAsync(
        MailboxGrant grant,
        MailboxGrantSecret consent,
        MailboxTokenAnswer answer,
        CancellationToken cancellationToken
    )
    {
        DateTimeOffset now = _clock.GetUtcNow();
        bool replaced =
            answer.RevealRefreshToken() is { } token
            && token != consent.RevealRefreshToken();
        if (!replaced && now - grant.RenewedAt < TimeStoredEvery)
        {
            return;
        }
        try
        {
            string payload = replaced
                ? MailboxGrantSeal.Protect(
                    protector,
                    MailboxGrantSeal.Grant(
                        grant.ConnectionId,
                        grant.DatabaseIndex
                    ),
                    consent.WithRefreshToken(answer.RevealRefreshToken()!)
                )
                : grant.ProtectedPayload!;
            // False when a disconnect, a new consent or another node came
            // first.
            await store.TryRenewAsync(grant, payload, now, cancellationToken);
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            LogNotStored(_logger, grant.ProviderId, error.GetType().Name);
        }
    }

    private MailboxGrantSecret Open(MailboxGrant grant)
    {
        MailboxGrantSecret? consent = null;
        try
        {
            if (grant.ProtectedPayload is { } payload)
            {
                consent = MailboxGrantSeal.Open(
                    protector,
                    MailboxGrantSeal.Grant(
                        grant.ConnectionId,
                        grant.DatabaseIndex
                    ),
                    payload
                );
            }
        }
        catch (Exception)
        {
            // A key store that does not answer: the next try may open it.
        }
        return consent
            ?? throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
    }

    // The provider id is outside the seal, so what is inside decides whether
    // this token may go to that provider. The directory is the one of the
    // account, not "organizations".
    private static string Tenant(
        OidcProvider provider,
        MailboxGrant grant,
        MailboxGrantSecret consent
    )
    {
        string issuer = consent.Account.Issuer;
        if (
            consent.Account.ProviderId == grant.ProviderId
            && MailboxProviders.IsSameClient(
                provider.Profile,
                consent.ClientId,
                provider.ClientId
            )
        )
        {
            if (
                provider.Profile == OidcProviderProfile.Google
                && issuer == OidcIssuers.Google
            )
            {
                return "";
            }
            if (
                provider.Profile == OidcProviderProfile.Microsoft
                && issuer.StartsWith(MicrosoftIssuer, StringComparison.Ordinal)
                && issuer.EndsWith(MicrosoftVersion, StringComparison.Ordinal)
                && issuer.Length
                    > MicrosoftIssuer.Length + MicrosoftVersion.Length
            )
            {
                string tenant = issuer[
                    MicrosoftIssuer.Length..^MicrosoftVersion.Length
                ];
                if (
                    MailboxTokenEndpoint.IsDirectory(tenant)
                    && tenant != OidcProvider.MicrosoftConsumerTenant
                    && (
                        provider.MicrosoftTenantId == "organizations"
                        || provider.MicrosoftTenantId == tenant
                    )
                )
                {
                    return tenant;
                }
            }
        }
        throw NotConfigured();
    }

    // The four codes of the RFC, and only from a refusal: an outage that
    // repeats one of them ends nothing.
    private static bool EndsConsent(
        OidcProvider provider,
        MailboxTokenAnswer answer
    ) =>
        answer.StatusCode is >= 400 and < 500 and not (408 or 429)
        && (
            answer.Error
                is "invalid_grant"
                    or "interaction_required"
                    or "consent_required"
            || answer.Error == "admin_policy_enforced"
                && provider.Profile == OidcProviderProfile.Google
        );

    private static MailboxRenewal Read(
        OidcProvider provider,
        MailboxTokenAnswer answer,
        MailCapability capabilities,
        string mailboxId
    )
    {
        if (answer.StatusCode == 200)
        {
            return
                answer.RevealAccessToken() is { } token
                && answer.ExpiresAt is { } expiresAt
                ? new(
                    provider.Profile == OidcProviderProfile.Google
                        ? MailTokenAudience.Gmail
                        : MailTokenAudience.MicrosoftGraph,
                    token,
                    expiresAt
                )
                {
                    Capabilities = capabilities,
                    MailboxId =
                        provider.Profile == OidcProviderProfile.Google
                            ? null
                            : mailboxId,
                }
                : throw new MailSubmissionException(
                    MailFailure.Unavailable,
                    statusCode: 200
                )
                {
                    Diagnostics = new(MailTransportCause.Protocol),
                };
        }
        throw Refused(
            answer switch
            {
                { StatusCode: null or 408 or >= 500 } =>
                    MailFailure.Unavailable,
                { StatusCode: 429 } or { Error: "temporarily_unavailable" } =>
                    MailFailure.Throttled,
                // invalid_client too: the credential is the host's own.
                _ => MailFailure.InvalidConfiguration,
            },
            answer
        );
    }

    private async Task<MailboxGrant?> FindAsync(
        MailboxGrant grant,
        CancellationToken cancellationToken
    )
    {
        MailboxGrant? current = await PortAsync(
            () =>
                store.FindAsync(
                    grant.ConnectionId,
                    grant.DatabaseIndex,
                    cancellationToken
                ),
            cancellationToken
        );
        return
            current is null
            || current.IsFor(grant.ConnectionId, grant.DatabaseIndex)
                && current.ProviderId == grant.ProviderId
            ? current
            // Another row, or a consent of another provider: the next try
            // starts from it.
            : throw Failed(MailFailure.Unavailable);
    }

    // A port of the host. Whatever it throws means that nothing is known, also
    // a MailSubmissionException: it could claim an unknown outcome.
    private static async Task<T> PortAsync<T>(
        Func<Task<T>> call,
        CancellationToken cancellationToken
    )
    {
        try
        {
            return await call();
        }
        catch (Exception error)
            when (error is not OperationCanceledException
                || !cancellationToken.IsCancellationRequested
            )
        {
            throw new MailSubmissionException(MailFailure.Unavailable)
            {
                Diagnostics = new(MailTransportCause.Configuration),
            };
        }
    }

    private static MailSubmissionException Failed(MailFailure failure) =>
        new(failure);

    private static MailSubmissionException NotConfigured() =>
        new(MailFailure.InvalidConfiguration)
        {
            Diagnostics = new(MailTransportCause.Configuration),
        };

    private static MailSubmissionException Refused(
        MailFailure failure,
        MailboxTokenAnswer answer
    ) =>
        new(failure, answer.RetryAfter, answer.StatusCode)
        {
            ProviderErrorCode = answer.Error,
        };

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The consent of a mailbox at {ProviderId} ended: {Error}. The person has to connect it again."
    )]
    private static partial void LogEnded(
        ILogger logger,
        string providerId,
        string? error
    );

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "The renewed consent of a mailbox at {ProviderId} was not stored ({ErrorType}); the stored one stays in use."
    )]
    private static partial void LogNotStored(
        ILogger logger,
        string providerId,
        string errorType
    );
}

// Tags are the provider id and an outcome; the id of a row that names no
// provider of this host is not one.
internal static class MailboxGrantTelemetry
{
    private static readonly Counter<long> Renewals =
        MailTelemetry.Meter.CreateCounter<long>(
            "tasselli.mail.mailbox.renewals",
            description: "Renewals of connected mailboxes, by provider and outcome."
        );

    private static readonly Counter<long> EndedConsents =
        MailTelemetry.Meter.CreateCounter<long>(
            "tasselli.mail.mailbox.consents_ended",
            description: "Consents of connected mailboxes that a renewal found ended, by provider."
        );

    internal static void Renewed(string? providerId, string outcome) =>
        Renewals.Add(
            1,
            new KeyValuePair<string, object?>(
                "provider",
                providerId ?? "unknown"
            ),
            new KeyValuePair<string, object?>("outcome", outcome)
        );

    internal static void Ended(string providerId) =>
        EndedConsents.Add(
            1,
            new KeyValuePair<string, object?>("provider", providerId)
        );
}
