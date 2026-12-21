using System.Diagnostics;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

public sealed partial class StrongAuthenticationService
{
    /// <summary>
    /// Issues a one-use step-up proof from primary identity freshly verified
    /// by the trusted host, for example by the OIDC reauthentication bridge.
    /// Epochs must be captured before the ceremony. Never bind the actor or
    /// these arguments from client JSON. This does not assert local MFA.
    /// Records a fresh-login proof (Authentication.Verified); a host
    /// authority completing a provider reauthentication passes
    /// verification.Freshness == RecentSession to the overload with
    /// recentProviderSession instead.
    /// </summary>
    public Task<AuthenticationTicket> CompletePrimaryStepUpAsync(
        long expectedCredentialVersion,
        long expectedSessionVersion,
        CancellationToken cancellationToken = default
    ) =>
        CompletePrimaryStepUpAsync(
            expectedCredentialVersion,
            expectedSessionVersion,
            recentProviderSession: false,
            cancellationToken
        );

    /// <summary>
    /// CompletePrimaryStepUpAsync for a provider reauthentication.
    /// recentProviderSession marks a proof that accepted a recent provider
    /// session instead of a fresh login: the completion and the redeemed
    /// VerifiedAuthentication carry RecentProviderSession, and the audit row is
    /// Authentication.VerifiedRecentSession instead of Authentication.Verified.
    /// </summary>
    public Task<AuthenticationTicket> CompletePrimaryStepUpAsync(
        long expectedCredentialVersion,
        long expectedSessionVersion,
        bool recentProviderSession,
        CancellationToken cancellationToken = default
    ) =>
        CompletePrimaryStepUpAsync(
            expectedCredentialVersion,
            expectedSessionVersion,
            recentProviderSession,
            false,
            cancellationToken
        );

    // accountChange mints a Primary account change proof (RFC 0010), which
    // meets only the Primary change level of a subject without a factor.
    internal async Task<AuthenticationTicket> CompletePrimaryStepUpAsync(
        long expectedCredentialVersion,
        long expectedSessionVersion,
        bool recentProviderSession,
        bool accountChange,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity = StartStepUp("primary");
        try
        {
            return await CompletePrimaryStepUpCoreAsync(
                expectedCredentialVersion,
                expectedSessionVersion,
                recentProviderSession,
                accountChange,
                cancellationToken
            );
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    private async Task<AuthenticationTicket> CompletePrimaryStepUpCoreAsync(
        long expectedCredentialVersion,
        long expectedSessionVersion,
        bool recentProviderSession,
        bool accountChange,
        CancellationToken cancellationToken
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
        if (accountChange)
        {
            await RequireAccountChangePurposeAsync(subject, cancellationToken);
        }
        AuthenticationPolicy policy = await PolicyAsync(
            actor,
            subject,
            AuthenticationOperation.StepUp,
            cancellationToken
        );
        RequirePrimary(actor, policy);
        RequireMethod(policy, StrongAuthenticationMethods.Primary);
        AuthenticationAccount account = await AccountAsync(
            subject,
            cancellationToken
        );
        if (
            actor.Assurance != AuthenticationAssurance.Primary
            || actor.SecurityVersion != account.SecurityVersion
            || expectedCredentialVersion != account.CredentialVersion
            || expectedSessionVersion != account.SessionVersion
            || !AuthenticationRules.Meets(
                actor.Assurance,
                policy.RequiredAssurance
            )
        )
        {
            throw Error("Authentication.StepUpRequired");
        }
        AuthenticationChallenge challenge = Challenge(
            actor,
            policy,
            subject,
            AuthenticationPurpose.StepUp,
            StrongAuthenticationMethods.Primary,
            account.SecurityVersion,
            "",
            _options.CompletionLifetime,
            account.CredentialVersion
        ) with
        {
            AccountChange = accountChange,
        };
        return await TicketAsync(
            account,
            account.Version,
            actor,
            policy,
            challenge,
            AuthenticationAssurance.Primary,
            static fresh => fresh,
            cancellationToken,
            consumeChallenge: false,
            authenticatedAt: actor.AuthenticatedAt,
            recentProviderSession: recentProviderSession,
            stored: account
        );
    }

    private void RequireVerificationActor(
        AuthenticationActor actor,
        AuthenticationPolicy policy,
        AuthenticationPurpose purpose,
        AuthenticationAccount account
    )
    {
        if (
            purpose != AuthenticationPurpose.StepUp
            || !policy.AllowStepUpFromExistingSession
        )
        {
            RequirePrimary(actor, policy);
            return;
        }
        if (
            actor.AuthenticatedAt is not { } at
            || at > clock.GetUtcNow()
            || actor.SecurityVersion != account.SecurityVersion
            || !AuthenticationRules.Meets(
                actor.Assurance,
                AuthenticationAssurance.Primary
            )
        )
        {
            throw Error("Authentication.PrimaryRequired");
        }
    }
}
