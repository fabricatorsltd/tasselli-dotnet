using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

/// <summary>
/// Scoped, one per request; not for concurrent use inside one scope. While
/// RunAsAsync runs, a StrongAuthenticationService built with this scope uses
/// its actor instead of asking the host authority.
/// </summary>
public sealed class AuthenticationActorScope
{
    private AuthenticationAssurance _stepUpSessionAssurance;
    private string? _stepUpBinding;

    /// <summary>
    /// The step-up proof redeemed for this request by the Foundation assurance
    /// wrapper, or null. While set, actors of the same subject, session
    /// binding and security version carry its assurance and time when that
    /// does not lower them.
    /// </summary>
    public VerifiedAuthentication? StepUp { get; private set; }

    internal AuthenticationActor? Actor { get; private set; }

    // Set once an enrollment challenge recorded StepUp for its completion.
    internal bool StepUpRecorded { get; set; }

    /// <summary>
    /// Trusted host seam; nests and restores the previous actor when body
    /// ends. Build the actor only from server-verified state, never from
    /// request input.
    /// </summary>
    public async Task<T> RunAsAsync<T>(
        AuthenticationActor actor,
        Func<Task<T>> body
    )
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(body);
        AuthenticationActor? previous = Actor;
        Actor = actor;
        try
        {
            return await body();
        }
        finally
        {
            Actor = previous;
        }
    }

    public Task RunAsAsync(AuthenticationActor actor, Func<Task> body)
    {
        ArgumentNullException.ThrowIfNull(body);
        return RunAsAsync(actor, async () =>
        {
            await body();
            return true;
        });
    }

    internal void SetStepUp(
        VerifiedAuthentication verified,
        AuthenticationAssurance sessionAssurance,
        string binding
    )
    {
        ArgumentNullException.ThrowIfNull(verified);
        ArgumentException.ThrowIfNullOrEmpty(binding);
        if (StepUp is not null)
        {
            throw new InvalidOperationException(
                "A step-up proof was already redeemed for this request."
            );
        }
        StepUp = verified;
        _stepUpSessionAssurance = sessionAssurance;
        _stepUpBinding = binding;
    }

    // Applies only to the proof's subject on the proof's session binding, at
    // the proof's security version, and never lowers the actor's or the
    // session's assurance; the elevation is kept as is.
    internal AuthenticationActor Apply(AuthenticationActor actor)
    {
        if (
            StepUp is not { } proof
            || actor.Subject is null
            || actor.Subject != proof.Subject
        )
        {
            return actor;
        }
        if (actor.SessionBinding != _stepUpBinding)
        {
            throw new InvalidOperationException(
                "The authentication actor must use the session binding (SessionClient.Binding) of the request that carried the step-up proof."
            );
        }
        return
            AuthenticationRules.Meets(proof.Assurance, _stepUpSessionAssurance)
            && AuthenticationRules.Meets(proof.Assurance, actor.Assurance)
            && actor.SecurityVersion == proof.SecurityVersion
            ? actor with
            {
                Assurance = proof.Assurance,
                AuthenticatedAt = proof.AuthenticatedAt,
            }
            : actor;
    }
}
