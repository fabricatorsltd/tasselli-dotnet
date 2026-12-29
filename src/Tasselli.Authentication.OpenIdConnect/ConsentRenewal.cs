using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// Renews one grant. Several nodes may do it at once without a lock: neither
// provider ends a refresh token because it was used. A new one is stored only
// over the version that was read, so nothing of an older consent is written
// over a newer one.
internal sealed class ConsentRenewal<TGrant>(
    ConsentFeature feature,
    ConsentProviders providers,
    MailboxTokenEndpoint endpoint,
    IConsentGrants<TGrant> store,
    ISecretProtector protector,
    ILogger logger,
    IServiceProvider services
)
    where TGrant : class, IConsentGrant
{
    private const string MicrosoftIssuer = "https://login.microsoftonline.com/";
    private const string MicrosoftVersion = "/v2.0";
    private static readonly TimeSpan TimeStoredEvery = TimeSpan.FromDays(1);

    private readonly TimeProvider _clock =
        services.GetRequiredService<TimeProvider>();

    // Throws ConsentRenewalException only, and OperationCanceledException when
    // the caller cancels.
    public async Task<ConsentRenewed<TGrant>> RenewAsync(
        TGrant grant,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(grant);
        cancellationToken.ThrowIfCancellationRequested();
        if (grant.EndedAt is not null)
        {
            throw Failed(ConsentRenewalFailure.Ended);
        }
        OidcProvider? provider = providers.Find(grant.ProviderId);
        string outcome = "unavailable";
        try
        {
            ConsentRenewed<TGrant> renewal = await RenewAsync(
                provider ?? throw NotConfigured(),
                grant,
                cancellationToken
            );
            outcome = "renewed";
            return renewal;
        }
        catch (ConsentRenewalException error)
        {
            outcome = error.Failure switch
            {
                ConsentRenewalFailure.Ended => "ended",
                ConsentRenewalFailure.Misconfigured => "refused",
                ConsentRenewalFailure.Throttled => "throttled",
                _ => "unavailable",
            };
            throw;
        }
        finally
        {
            feature.Metrics.Renewed(provider?.Id, outcome);
        }
    }

    private async Task<ConsentRenewed<TGrant>> RenewAsync(
        OidcProvider provider,
        TGrant grant,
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
            ConsentSecret consent = Open(grant);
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
                ConsentRenewed<TGrant> renewal = Read(
                    provider,
                    answer,
                    grant,
                    consent
                );
                await StoreAsync(grant, consent, answer, cancellationToken);
                return renewal;
            }
            if (!again)
            {
                TGrant? current = await FindAsync(grant, cancellationToken);
                if (current is null or { EndedAt: not null })
                {
                    throw Refused(ConsentRenewalFailure.Ended, answer);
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
    private async Task<ConsentRenewalException> EndAsync(
        OidcProvider provider,
        TGrant grant,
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
            feature.Metrics.Ended(provider.Id);
            feature.LogEnded(logger, provider.Id, answer.Error);
            return Refused(ConsentRenewalFailure.Ended, answer);
        }
        // A consent that came in between holds: the next try uses it.
        return await FindAsync(grant, cancellationToken) is { EndedAt: null }
            ? Failed(ConsentRenewalFailure.Unavailable)
            : Refused(ConsentRenewalFailure.Ended, answer);
    }

    // The access token is good whatever happens here: a new refresh token that
    // is not stored is dropped, and the stored one still works.
    private async Task StoreAsync(
        TGrant grant,
        ConsentSecret consent,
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
                ? feature.Seal.Protect(
                    protector,
                    feature.Seal.Grant(grant.ConnectionId, grant.DatabaseIndex),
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
            feature.LogNotStored(
                logger,
                grant.ProviderId,
                error.GetType().Name
            );
        }
    }

    private ConsentSecret Open(TGrant grant)
    {
        ConsentSecret? consent = null;
        try
        {
            if (grant.ProtectedPayload is { } payload)
            {
                consent = feature.Seal.Open(
                    protector,
                    feature.Seal.Grant(grant.ConnectionId, grant.DatabaseIndex),
                    payload
                );
            }
        }
        catch (Exception)
        {
            // A key store that does not answer: the next try may open it.
        }
        return consent
            ?? throw new ConsentRenewalException(
                ConsentRenewalFailure.Unavailable
            )
            {
                Cause = ConsentRenewalCause.Configuration,
            };
    }

    // The provider id is outside the seal, so what is inside decides whether
    // this token may go to that provider. The directory is the one of the
    // account, not "organizations".
    private static string Tenant(
        OidcProvider provider,
        TGrant grant,
        ConsentSecret consent
    )
    {
        string issuer = consent.Account.Issuer;
        if (
            consent.Account.ProviderId == grant.ProviderId
            && ConsentProviders.IsSameClient(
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

    private static ConsentRenewed<TGrant> Read(
        OidcProvider provider,
        MailboxTokenAnswer answer,
        TGrant grant,
        ConsentSecret consent
    )
    {
        if (answer.StatusCode == 200)
        {
            return
                answer.RevealAccessToken() is { } token
                && answer.ExpiresAt is { } expiresAt
                ? new(provider, grant, consent, token, expiresAt)
                : throw new ConsentRenewalException(
                    ConsentRenewalFailure.Unavailable,
                    statusCode: 200
                )
                {
                    Cause = ConsentRenewalCause.Protocol,
                };
        }
        throw Refused(
            answer switch
            {
                { StatusCode: null or 408 or >= 500 } =>
                    ConsentRenewalFailure.Unavailable,
                { StatusCode: 429 } or { Error: "temporarily_unavailable" } =>
                    ConsentRenewalFailure.Throttled,
                // invalid_client too: the credential is the host's own.
                _ => ConsentRenewalFailure.Misconfigured,
            },
            answer
        );
    }

    private async Task<TGrant?> FindAsync(
        TGrant grant,
        CancellationToken cancellationToken
    )
    {
        TGrant? current = await PortAsync(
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
            : throw Failed(ConsentRenewalFailure.Unavailable);
    }

    // A port of the host. Whatever it throws means that nothing is known, also
    // an exception of the mail or of the engine itself.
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
            throw new ConsentRenewalException(ConsentRenewalFailure.Unavailable)
            {
                Cause = ConsentRenewalCause.Configuration,
            };
        }
    }

    private static ConsentRenewalException Failed(
        ConsentRenewalFailure failure
    ) => new(failure);

    private static ConsentRenewalException NotConfigured() =>
        new(ConsentRenewalFailure.Misconfigured)
        {
            Cause = ConsentRenewalCause.Configuration,
        };

    private static ConsentRenewalException Refused(
        ConsentRenewalFailure failure,
        MailboxTokenAnswer answer
    ) =>
        new(failure, answer.RetryAfter, answer.StatusCode)
        {
            Error = answer.Error,
        };
}

// An access token, with the grant that was renewed, which can be newer than the
// one asked for, and what it was sealed with.
internal sealed class ConsentRenewed<TGrant>(
    OidcProvider provider,
    TGrant grant,
    ConsentSecret consent,
    string accessToken,
    DateTimeOffset expiresAt
)
{
    public OidcProvider Provider { get; } = provider;
    public TGrant Grant { get; } = grant;
    public ConsentSecret Consent { get; } = consent;
    public DateTimeOffset ExpiresAt { get; } = expiresAt;

    public string RevealAccessToken() => accessToken;

    public override string ToString() => "[consent renewed]";
}

internal enum ConsentRenewalFailure
{
    // The provider no longer accepts the consent, or it is gone.
    Ended,

    // The host has to change something: a client, a secret, a provider.
    Misconfigured,
    Throttled,

    // Nothing is known about the consent: try again later.
    Unavailable,
}

// Where a failure without an answer of the provider came from.
internal enum ConsentRenewalCause
{
    Configuration,
    Protocol,
}

// Why a renewal gave no token. A feature turns it into its public exception.
[SuppressMessage(
    "Design",
    "CA1064:Exceptions should be public",
    Justification = "It never leaves the packages: each feature turns it into its public one."
)]
internal sealed class ConsentRenewalException(
    ConsentRenewalFailure failure,
    TimeSpan? retryAfter = null,
    int? statusCode = null
) : Exception("The consent was not renewed.")
{
    public ConsentRenewalFailure Failure { get; } = failure;
    public TimeSpan? RetryAfter { get; } = retryAfter;
    public int? StatusCode { get; } = statusCode;

    // The OAuth code of a refusal.
    public string? Error { get; init; }
    public ConsentRenewalCause? Cause { get; init; }
}
