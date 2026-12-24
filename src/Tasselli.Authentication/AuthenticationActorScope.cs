using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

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
    /// The step-up proof redeemed for this request by the Tasselli assurance
    /// wrapper, or null. While set, actors of the same subject, session
    /// binding and security version carry its assurance and time when that
    /// does not lower them.
    /// </summary>
    public VerifiedAuthentication? StepUp { get; private set; }

    internal AuthenticationActor? Actor { get; private set; }

    // The session whose own login this request counts as Primary: one a
    // remembered factor admitted, on a request whose tenant did not opt in to
    // relaxations (RFC 0002). Set by the access check of the tenant, before
    // any assurance of the request is measured.
    private Guid? _primarySession;

    // The tenant of the request (RFC 0017): one admission with its work at a
    // time, because the access evaluator and the proof of this scope are not
    // safe for concurrent use. Tenant is set while the admitted work runs.
    private int _tenantTaken;
    private volatile string? _tenant;

    internal string? Tenant
    {
        get => _tenant;
        set => _tenant = value;
    }

    // What ends the tenants of the request with it: one for all the calls that
    // enter a tenant, read and set under a lock on this scope, because those
    // calls may run in parallel.
    internal object? TenantEnd { get; set; }

    // Set once an enrollment challenge recorded StepUp for its completion.
    internal bool StepUpRecorded { get; set; }

    // Set by every Tasselli site that redeems the step-up header, whatever
    // the outcome: the header is read once per request, so a proof spent
    // below the level is never redeemed again by a later check.
    internal bool StepUpHeaderRedeemed { get; set; }

    // The level and age a StepUp access rule raised for this request (RFC
    // 0002): every assurance check of a StrongAuthenticationService built
    // with this scope is held to it as well, a factor management check only
    // when the subject has a factor to give.
    internal AssuranceRequirement? Floor { get; private set; }

    // The account change rule source of Tasselli identity (RFC 0010), set
    // where identity registers this scope, so every StrongAuthenticationService
    // of the request applies FreshFactor whatever the host authority.
    internal Lazy<AccountChangeSupport?>? ChangeRules { get; init; }

    // The attempt limit of the step-up codes, read on the first code.
    internal Lazy<StepUpLimit?>? StepUpLimit { get; init; }

    // The account change proof redeemed for this request on an account change
    // route in FreshFactor mode (RFC 0010). It raises no actor: only the
    // account change checks read it.
    internal AccountChangeProof? AccountChange { get; private set; }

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

    internal bool TryTakeTenant() =>
        Interlocked.CompareExchange(ref _tenantTaken, 1, 0) == 0;

    internal void ReleaseTenant() => Volatile.Write(ref _tenantTaken, 0);

    internal void SetAccountChange(AccountChangeProof proof)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (AccountChange is not null || StepUp is not null)
        {
            throw new InvalidOperationException(
                "A step-up proof was already redeemed for this request."
            );
        }
        AccountChange = proof;
    }

    internal void CountAsPrimary(Guid sessionId) => _primarySession = sessionId;

    internal bool CountsAsPrimary(Guid sessionId) =>
        _primarySession == sessionId;

    internal void RaiseFloor(AssuranceRequirement floor)
    {
        ArgumentNullException.ThrowIfNull(floor);
        Floor = AssuranceFold.Fold([(Floor, true), (floor, true)]).Requirement;
    }

    internal void SetStepUp(
        VerifiedAuthentication verified,
        AuthenticationAssurance sessionAssurance,
        string binding
    )
    {
        ArgumentNullException.ThrowIfNull(verified);
        ArgumentException.ThrowIfNullOrEmpty(binding);
        if (StepUp is not null || AccountChange is not null)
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
        // The session's own login only: a proof folded in below is a live
        // factor and still lifts it.
        if (
            actor.SessionId is { } session
            && _primarySession == session
            && AuthenticationRules.Meets(
                actor.Assurance,
                AuthenticationAssurance.MultiFactor
            )
        )
        {
            actor = actor with { Assurance = AuthenticationAssurance.Primary };
        }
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
