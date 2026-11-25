using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

public sealed partial class StrongAuthenticationService
{
    /// <summary>
    /// Issues a one-use step-up proof from primary identity freshly verified
    /// by the trusted host, for example by the OIDC reauthentication bridge.
    /// Epochs must be captured before the ceremony. Never bind the actor or
    /// these arguments from client JSON. This does not assert local MFA.
    /// </summary>
    public async Task<AuthenticationTicket> CompletePrimaryStepUpAsync(
        long expectedCredentialVersion,
        long expectedSessionVersion,
        CancellationToken cancellationToken = default
    )
    {
        AuthenticationActor actor = await ActorAsync(cancellationToken);
        AuthenticationSubject subject = RequireSubject(actor);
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
        );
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
            authenticatedAt: actor.AuthenticatedAt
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
