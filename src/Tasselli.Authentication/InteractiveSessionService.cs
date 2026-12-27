using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Authentication;

public sealed class InteractiveSessionOptions
{
    public string Authority { get; set; } = "";
    public string ApplicationId { get; set; } = "";
    public TimeSpan AccessLifetime { get; set; } = TimeSpan.FromMinutes(5);
    public TimeSpan RefreshLifetime { get; set; } = TimeSpan.FromDays(14);
    public TimeSpan AbsoluteLifetime { get; set; } = TimeSpan.FromDays(30);
    public TimeSpan RetryWindow { get; set; } = TimeSpan.FromSeconds(30);
    public int MaximumSessions { get; set; } = 10;

    /// <summary>Absolute lifetime of a transient ("do not remember me") session, at least 1 minute; the effective value is at most AbsoluteLifetime.</summary>
    public TimeSpan TransientAbsoluteLifetime { get; set; } =
        TimeSpan.FromHours(12);

    internal TimeSpan EffectiveTransientLifetime =>
        TransientAbsoluteLifetime < AbsoluteLifetime
            ? TransientAbsoluteLifetime
            : AbsoluteLifetime;

    public bool IsValid() =>
        !string.IsNullOrWhiteSpace(Authority)
        && Authority.Length <= 128
        && !Authority.Any(char.IsControl)
        && !string.IsNullOrWhiteSpace(ApplicationId)
        && ApplicationId.Length <= 128
        && !ApplicationId.Any(char.IsControl)
        && AccessLifetime >= TimeSpan.FromSeconds(30)
        && AccessLifetime <= TimeSpan.FromMinutes(15)
        && RefreshLifetime >= AccessLifetime
        && RefreshLifetime <= AbsoluteLifetime
        && AbsoluteLifetime >= TimeSpan.FromMinutes(1)
        && AbsoluteLifetime <= TimeSpan.FromDays(90)
        && RetryWindow >= TimeSpan.FromSeconds(1)
        && RetryWindow <= TimeSpan.FromMinutes(1)
        && MaximumSessions is >= 1 and <= 100
        && TransientAbsoluteLifetime >= TimeSpan.FromMinutes(1)
        && TransientAbsoluteLifetime <= TimeSpan.FromDays(90);
}

public sealed partial class InteractiveSessionService(
    IInteractiveSessionStore store,
    ISessionPrincipalSource principals,
    IOptions<InteractiveSessionOptions> configured,
    TimeProvider clock
)
{
    /// <summary>Upper bound of ListSessionsAsync, the largest MaximumSessions.</summary>
    public const int MaximumListedSessions = 100;

    // The Authentication package has no logging dependency; operators read
    // these through the "Tasselli.Authentication" meter.
    private static readonly Meter Telemetry = new("Tasselli.Authentication");

    private static readonly Counter<long> HookFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.post_login.failures",
            description: "Post-login hooks that threw or were cancelled; the login still succeeded."
        );

    private static readonly Counter<long> DecoyRevokeFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.authentication.decoy_revoke_failures",
            description: "Decoy sessions the session backstop could not revoke; the login was refused all the same."
        );

    private static readonly Counter<long> AdmissionRevokeFailures =
        Telemetry.CreateCounter<long>(
            "tasselli.authentication.admission_revoke_failures",
            description: "Sessions a refused login admission could not revoke; the login was refused all the same."
        );

    private readonly IPostLoginHook[] _hooks = [];

    private readonly LoginFlowScope? _flow;

    private readonly IImpersonationAuthorizer? _impersonation;

    private readonly ISecurityEventObserver[] _observers = [];

    private readonly ISessionEndChannel[] _sessionEnds = [];

    // The staff principal of an impersonation session, once per scope.
    private (AuthenticationSubject Subject, SessionPrincipal Principal)? _actor;

    private readonly InteractiveSessionOptions _options =
        configured.Value.IsValid()
            ? configured.Value
            : throw new OptionsValidationException(
                nameof(InteractiveSessionOptions),
                typeof(InteractiveSessionOptions),
                ["Invalid session configuration."]
            );

    // The decoy hooks this instance received.
    internal DecoyGate Decoys { get; } = DecoyGate.Disabled;

    /// <summary>Runs every IPostLoginHook after each new session, with how the login was made from the scoped LoginFlowScope.</summary>
    public InteractiveSessionService(
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> configured,
        TimeProvider clock,
        IEnumerable<IPostLoginHook> hooks,
        LoginFlowScope flow
    )
        : this(store, principals, configured, clock)
    {
        ArgumentNullException.ThrowIfNull(hooks);
        ArgumentNullException.ThrowIfNull(flow);
        _hooks = [.. hooks];
        _flow = flow;
    }

    /// <summary>Also re-runs impersonation (an IImpersonationAuthorizer) at every refresh of an impersonation session; without one such a refresh ends the session.</summary>
    public InteractiveSessionService(
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> configured,
        TimeProvider clock,
        IEnumerable<IPostLoginHook> hooks,
        LoginFlowScope flow,
        IImpersonationAuthorizer? impersonation = null,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(store, principals, configured, clock, hooks, flow)
    {
        _impersonation = impersonation;
        _observers = [.. observers ?? []];
    }

    /// <summary>Also receives the optional decoy catalog and attempt observers of intrusion detection; the container uses it when an IDecoyCatalog is registered.</summary>
    public InteractiveSessionService(
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> configured,
        TimeProvider clock,
        IEnumerable<IPostLoginHook> hooks,
        LoginFlowScope flow,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts,
        IImpersonationAuthorizer? impersonation = null,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(
            store,
            principals,
            configured,
            clock,
            hooks,
            flow,
            impersonation,
            observers
        )
    {
        Decoys = DecoyGate.Create(decoys, attempts);
    }

    /// <summary>Also publishes a SessionEnd to every ISessionEndChannel after each committed write that ends sessions.</summary>
    [OverloadResolutionPriority(-1)]
    public InteractiveSessionService(
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> configured,
        TimeProvider clock,
        IEnumerable<IPostLoginHook> hooks,
        LoginFlowScope flow,
        IEnumerable<ISessionEndChannel> sessionEnds,
        IImpersonationAuthorizer? impersonation = null,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(
            store,
            principals,
            configured,
            clock,
            hooks,
            flow,
            impersonation,
            observers
        )
    {
        ArgumentNullException.ThrowIfNull(sessionEnds);
        _sessionEnds = [.. sessionEnds];
    }

    /// <summary>The intrusion detection constructor that also publishes a SessionEnd to every ISessionEndChannel.</summary>
    [OverloadResolutionPriority(-1)]
    public InteractiveSessionService(
        IInteractiveSessionStore store,
        ISessionPrincipalSource principals,
        IOptions<InteractiveSessionOptions> configured,
        TimeProvider clock,
        IEnumerable<IPostLoginHook> hooks,
        LoginFlowScope flow,
        IDecoyCatalog? decoys,
        IEnumerable<IAuthenticationAttemptObserver>? attempts,
        IEnumerable<ISessionEndChannel> sessionEnds,
        IImpersonationAuthorizer? impersonation = null,
        IEnumerable<ISecurityEventObserver>? observers = null
    )
        : this(
            store,
            principals,
            configured,
            clock,
            hooks,
            flow,
            decoys,
            attempts,
            impersonation,
            observers
        )
    {
        ArgumentNullException.ThrowIfNull(sessionEnds);
        _sessionEnds = [.. sessionEnds];
    }

    public Task<SessionGrant> LoginAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        CancellationToken cancellationToken = default
    ) =>
        LoginWithInformationAsync(
            subject,
            proof,
            requestId,
            client,
            null,
            cancellationToken
        );

    public Task<SessionGrant> LoginWithInformationAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        SessionLoginInformation? loginInformation,
        CancellationToken cancellationToken = default
    ) =>
        LoginWithInformationAsync(
            subject,
            proof,
            requestId,
            client,
            loginInformation,
            new SessionLoginOptions(),
            cancellationToken
        );

    /// <summary>A login with per-login options. Persistent false caps the session at the effective TransientAbsoluteLifetime, whether or not the store keeps the flag.</summary>
    public async Task<SessionGrant> LoginWithInformationAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        SessionLoginInformation? loginInformation,
        SessionLoginOptions options,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(options);
        try
        {
            SessionGrant grant = await StartAsync(
                subject,
                proof,
                requestId,
                client,
                loginInformation,
                options,
                cancellationToken
            );
            if (!grant.Replayed)
            {
                await AfterLoginAsync(grant, cancellationToken);
            }
            return grant;
        }
        finally
        {
            _flow?.Clear();
        }
    }

    /// <summary>
    /// Trusted: the caller has checked the actor session, its freshness, the
    /// staff MFA policy and the authorizer. actor.Session.Authentication is
    /// the staff authentication to copy (the caller folds in a redeemed
    /// step-up or the elevation). Starts a session for target recording the
    /// staff actor, revokes the staff session and never counts toward
    /// MaximumSessions. A retry with the same requestId replays the grant.
    /// </summary>
    public async Task<SessionGrant> StartImpersonationAsync(
        SessionIdentity actor,
        AuthenticationSubject target,
        string reasonCode,
        string requestId,
        SessionClient client,
        ImpersonationGrant grant,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(actor);
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(grant);
        ValidateClient(client);
        if (actor.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.Nested
            );
        }
        AuthenticationSubject staff = actor.Session.Authentication.Subject;
        if (
            target == staff
            || !ImpersonationActions.ValidReason(reasonCode)
            || grant.MaximumLifetime < TimeSpan.FromMinutes(1)
            || grant.MaximumLifetime > TimeSpan.FromHours(8)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidInput"
            );
        }
        await PrincipalAsync(staff, null, cancellationToken);
        SessionPrincipal principal = await PrincipalAsync(
            target,
            NativeClientId(client),
            cancellationToken
        );
        if (Decoys.TryMatchSubject(target, out Guid decoyEntry))
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.Impersonation,
                    AuthenticationAttemptOutcome.Rejected,
                    clock.GetUtcNow()
                )
                {
                    Subject = target,
                    Decoy = true,
                    DecoyEntryId = decoyEntry,
                    ActorKey = AuthenticationRules.SubjectKey(staff),
                }
            );
            // The answer the route gives a target the product denies.
            throw AuthenticationPolicyEvaluator.Denied();
        }
        SessionGrant started = await store.StartImpersonationAsync(
            new(
                actor.Session,
                target,
                _options.ApplicationId,
                client,
                SecretHash(requestId),
                NewCredentials(),
                principal.Policy,
                clock.GetUtcNow(),
                _options.AccessLifetime,
                grant.MaximumLifetime,
                _options.RetryWindow
            )
            {
                ReasonCode = reasonCode,
            },
            cancellationToken
        );
        if (
            started.Session.Actor?.Subject != staff
            || started.Session.Authentication.Subject != target
            || started.Session.Restriction is not null
        )
        {
            throw Invalid();
        }
        if (!started.Replayed)
        {
            _flow?.Clear();
            // The store revoked the staff session this one replaces.
            await PublishAsync(
                staff,
                actor.Session.Id,
                SessionEndReasons.Impersonation
            );
            await EmitAsync(
                SecurityEventKind.ImpersonationStarted,
                started.Session,
                cancellationToken
            );
            await AfterLoginAsync(started, cancellationToken, staff);
        }
        return started with { Session = Restrict(started.Session, principal) };
    }

    /// <summary>Rotates the refresh token and returns the renewed session with new credentials. This overload does not evaluate conditional access; the /refresh route does.</summary>
    public Task<SessionGrant> RefreshAsync(
        string token,
        string requestId,
        SessionClient client,
        CancellationToken cancellationToken = default
    ) => RefreshAsync(token, requestId, client, null, cancellationToken);

    public async Task<SessionIdentity> AuthenticateAsync(
        string token,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        (SessionState state, FactorSeed? factors) = await ReadAsync(
            SecretHash(token),
            false,
            client,
            cancellationToken
        );
        SessionPrincipal principal = await PrincipalAsync(
            state.Authentication.Subject,
            NativeClientId(client),
            cancellationToken,
            factors
        );
        ImmutableArray<string> actorRoles = [];
        if (state.Actor is { } actor)
        {
            try
            {
                actorRoles = (
                    await ActorPrincipalAsync(actor.Subject, cancellationToken)
                ).Roles;
            }
            catch (StrongAuthenticationException error)
                when (error.Code == "Authentication.InvalidSession")
            {
                // Staff no longer eligible: the impersonation ends here.
                await EndAsync(state, cancellationToken);
            }
        }
        SessionRules.RequirePolicy(
            state.Authentication,
            principal.Policy,
            clock.GetUtcNow()
        );
        SessionState admitted = Elevated(
            Restrict(state, principal),
            principal.Policy
        );
        return new(admitted, principal.Roles)
        {
            ActorRoles = actorRoles,
            EndsAt = SessionRules.EndsAt(
                admitted,
                principal.Policy.MaximumAuthenticationAge
            ),
        };
    }

    /// <summary>Consumes a fresh step-up proof bound to this session and opens an elevation window. Requires SessionPolicy.ElevationLifetime and a store that implements ElevateSessionAsync, otherwise Authentication.ElevationUnavailable; recovery proofs never elevate. This overload does not evaluate conditional access; the /elevate route does.</summary>
    public Task<SessionState> ElevateAsync(
        string accessToken,
        SessionClient client,
        string proof,
        CancellationToken cancellationToken = default
    ) =>
        ElevateAsync(accessToken, client, proof, null, null, cancellationToken);

    /// <summary>Trusted transition after the product has cleared the restriction condition; the session keeps its capped lifetime. An actorKey, when given, is recorded on the audit row.</summary>
    public async Task<bool> LiftRestrictionAsync(
        string accessToken,
        SessionClient client,
        string? actorKey = null,
        CancellationToken cancellationToken = default
    )
    {
        if (actorKey is not null)
        {
            AuthenticationRules.ActorKey(actorKey);
        }
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            NativeClientId(client),
            cancellationToken
        );
        if (principal.Restriction is not null)
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
        return await store.LiftSessionRestrictionAsync(
            identity.Session,
            clock.GetUtcNow(),
            actorKey,
            cancellationToken
        );
    }

    public async Task LogoutAsync(
        string refreshToken,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        ValidateClient(client);
        SessionState? state = await store.ReadSessionAsync(
            SecretHash(refreshToken),
            true,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            cancellationToken
        );
        if (state is not null)
        {
            await EndOwnAsync(
                state,
                SessionEndReasons.Logout,
                cancellationToken
            );
        }
    }

    public Task RevokeAsync(
        string accessToken,
        SessionClient client,
        Guid? target = null,
        bool all = false,
        CancellationToken cancellationToken = default
    ) => RevokeAsync(accessToken, client, target, all, null, cancellationToken);

    /// <summary>
    /// RevokeAsync that also accepts stepUp, a step-up proof redeemed for this
    /// request on this session's binding, in place of a recent sign-in; it
    /// must meet SessionRevocationPolicy (assurance and age). An elevation
    /// window is never accepted. Without a recent sign-in or such a proof the
    /// call answers Authentication.StepUpRequired.
    /// </summary>
    public async Task RevokeAsync(
        string accessToken,
        SessionClient client,
        Guid? target,
        bool all,
        VerifiedAuthentication? stepUp,
        CancellationToken cancellationToken = default
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        // Inside impersonation only this session may be revoked (an exit).
        if (identity.Session.Actor is not null)
        {
            if (all || target is { } other && other != identity.Session.Id)
            {
                throw StrongAuthenticationException.ImpersonationRefused(
                    ImpersonationActions.SessionRevocation
                );
            }
            await EndOwnAsync(
                identity.Session,
                SessionEndReasons.Revoked,
                cancellationToken
            );
            return;
        }
        identity.RequireUnrestricted();
        await RequireRevocationAsync(
            identity,
            false,
            all,
            stepUp,
            cancellationToken
        );
        IReadOnlyList<EndedImpersonation> ended =
            await store.RevokeSessionReportingAsync(
                identity.Session,
                target ?? identity.Session.Id,
                clock.GetUtcNow(),
                all,
                cancellationToken
            );
        // The subject bounds the end, so a session id of another account
        // closes nothing.
        await PublishAsync(
            identity.Session.Authentication.Subject,
            all ? null : target ?? identity.Session.Id,
            SessionEndReasons.Revoked
        );
        await PublishEndedAsync(ended);
        await EmitEndedAsync(ended, cancellationToken);
    }

    public Task RevokeOtherSessionsAsync(
        string accessToken,
        SessionClient client,
        CancellationToken cancellationToken = default
    ) => RevokeOtherSessionsAsync(accessToken, client, null, cancellationToken);

    /// <summary>RevokeOtherSessionsAsync that accepts a step-up proof as RevokeAsync does.</summary>
    public Task RevokeOtherSessionsAsync(
        string accessToken,
        SessionClient client,
        VerifiedAuthentication? stepUp,
        CancellationToken cancellationToken = default
    ) =>
        RevokeOtherSessionsAsync(
            accessToken,
            client,
            stepUp,
            null,
            cancellationToken
        );

    /// <summary>
    /// The live sessions of the caller's account in this application, the
    /// caller's own first and marked Current, then the others newest first, at
    /// most MaximumListedSessions. Requires an unrestricted session and the
    /// current session policy, but no revocation step-up: revoking a listed
    /// session still asks for it. Refused inside an impersonation.
    /// </summary>
    public async Task<IReadOnlyList<SessionListEntry>> ListSessionsAsync(
        string accessToken,
        SessionClient client,
        CancellationToken cancellationToken = default
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        if (identity.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.SessionListing
            );
        }
        identity.RequireUnrestricted();
        return await store.ListSessionsAsync(
            identity.Session,
            clock.GetUtcNow(),
            MaximumListedSessions,
            cancellationToken
        );
    }

    /// <summary>
    /// Trusted directory/security-event hook, never bound to anonymous input:
    /// IInteractiveSessionStore.InvalidateSubjectReportingAsync, then one
    /// ImpersonationEnded event per impersonation it ended. actorKey, when
    /// set, is recorded as the audit actor key. A replayed eventId changes
    /// and reports nothing.
    /// </summary>
    public async Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        string? actorKey = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(subject);
        IReadOnlyList<EndedImpersonation> ended =
            await store.InvalidateSubjectReportingAsync(
                subject,
                eventId,
                clock.GetUtcNow(),
                actorKey,
                cancellationToken
            );
        await PublishAsync(subject, null, SessionEndReasons.Invalidated);
        await PublishEndedAsync(ended);
        await EmitEndedAsync(ended, cancellationToken);
    }

    /// <summary>
    /// Trusted: the caller has checked ISessionClaimsSource.CanSelectContextAsync.
    /// Writes the selected context id (null clears it) on this session; any
    /// restriction refuses. The selection survives refresh.
    /// </summary>
    public async Task<SessionState> SelectContextAsync(
        string accessToken,
        SessionClient client,
        string? contextId,
        CancellationToken cancellationToken = default
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        identity.RequireUnrestricted();
        SessionState stored = await store.SelectSessionContextAsync(
            identity.Session,
            client,
            contextId,
            clock.GetUtcNow(),
            cancellationToken
        );
        return identity.Session with { ContextId = stored.ContextId };
    }

    public static string NewRequestId() => AuthenticationRules.Token();

    // The other devices lose their remembered factors (RFC 0002) with their
    // sessions, in the same transaction, as revoking every session does: all
    // but the one whose hash the asking device presents (keptSecretHash). A
    // store whose context maps no remembered factor has none to revoke.
    internal async Task RevokeOtherSessionsAsync(
        string accessToken,
        SessionClient client,
        VerifiedAuthentication? stepUp,
        string? keptSecretHash,
        CancellationToken cancellationToken
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        if (identity.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.SessionRevocation
            );
        }
        identity.RequireUnrestricted();
        await RequireRevocationAsync(
            identity,
            true,
            false,
            stepUp,
            cancellationToken
        );
        IReadOnlyList<EndedImpersonation> ended = store
            is IRememberedFactorSessionStore keeping
            ? await keeping.RevokeOtherSessionsKeepingAsync(
                identity.Session,
                keptSecretHash,
                clock.GetUtcNow(),
                cancellationToken
            )
            : await store.RevokeOtherSessionsReportingAsync(
                identity.Session,
                clock.GetUtcNow(),
                cancellationToken
            );
        await SessionEndPublisher.PublishAsync(
            _sessionEnds,
            new SessionEnd(
                identity.Session.Authentication.Subject,
                null,
                identity.Session.Id,
                clock.GetUtcNow(),
                SessionEndReasons.RevokedOthers
            )
        );
        await PublishEndedAsync(ended);
        await EmitEndedAsync(ended, cancellationToken);
    }

    // The store-only liveness check of a realtime connection: the session row
    // and its token, without the product's principal source.
    internal async Task<SessionIdentity> AuthenticateStoredAsync(
        string token,
        SessionClient client,
        CancellationToken cancellationToken
    )
    {
        ValidateClient(client);
        SessionState state = await store.ReadSessionAsync(
            SecretHash(token),
            false,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            cancellationToken
        ) ?? throw Invalid();
        return new(state, []);
    }

    // The refresh with its access decision (RFC 0002): the callback runs after
    // the principal read and the impersonation re-authorization and before
    // RefreshSessionAsync, so a refusal leaves the refresh token unrotated.
    internal async Task<SessionGrant> RefreshAsync(
        string token,
        string requestId,
        SessionClient client,
        Func<
            RefreshAccessContext,
            CancellationToken,
            ValueTask<RefreshAccessOutcome>
        >? access,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity =
            AuthenticationActivities.Source.StartActivity(
                AuthenticationActivities.Refresh
            );
        try
        {
            SessionGrant grant = await RefreshCoreAsync(
                token,
                requestId,
                client,
                access,
                cancellationToken
            );
            activity?.SetTag("tasselli.refresh.outcome", "refreshed");
            return grant;
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // The elevation with its access check (RFC 0002): the callback runs after
    // the ElevationLifetime check and before the proof is consumed, and throws
    // when access refuses, so the proof stays unspent.
    internal async Task<SessionState> ElevateAsync(
        string accessToken,
        SessionClient client,
        string proof,
        Func<ElevateAccessContext, CancellationToken, ValueTask>? access,
        string? stepUpZoneId,
        CancellationToken cancellationToken
    )
    {
        using Activity? activity =
            AuthenticationActivities.Source.StartActivity(
                AuthenticationActivities.StepUp
            );
        activity?.SetTag("tasselli.step_up.phase", "elevate");
        try
        {
            SessionState state = await ElevateCoreAsync(
                accessToken,
                client,
                proof,
                access,
                stepUpZoneId,
                cancellationToken
            );
            if (state.Elevation is { } elevation)
            {
                activity?.SetTag(
                    "tasselli.step_up.method",
                    elevation.Method.ToString()
                );
                activity?.SetTag(
                    "tasselli.step_up.assurance",
                    elevation.Assurance.ToString()
                );
            }
            return state;
        }
        catch (Exception error)
            when (AuthenticationActivities.Fail(activity, error))
        {
            throw;
        }
    }

    // A selection the product no longer allows is cleared at refresh.
    internal Task ClearContextAsync(
        SessionState session,
        SessionClient client,
        CancellationToken cancellationToken
    ) =>
        store.SelectSessionContextAsync(
            session,
            client,
            null,
            clock.GetUtcNow(),
            cancellationToken
        );

    /// <summary>
    /// After a credential repair (enrollment or password change): lifts a
    /// stored SetupRequired or PasswordChangeRequired restriction when the
    /// principal source, read again, restricts the subject no more. Null when
    /// the session is unrestricted, carries another kind or is still
    /// restricted (the other repair is pending); false when the store had
    /// nothing stored to lift; true when lifted.
    /// </summary>
    internal async Task<bool?> LiftRepairedRestrictionAsync(
        string accessToken,
        SessionClient client,
        CancellationToken cancellationToken
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        if (
            identity.Session.Restriction?.Kind
            is not (
                SessionRestrictionKind.SetupRequired
                or SessionRestrictionKind.PasswordChangeRequired
            )
        )
        {
            return null;
        }
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            NativeClientId(client),
            cancellationToken
        );
        if (principal.Restriction is not null)
        {
            return null;
        }
        return await store.LiftSessionRestrictionAsync(
            identity.Session,
            clock.GetUtcNow(),
            null,
            cancellationToken
        );
    }

    /// <summary>
    /// After a factor enrollment committed in this session: raises it from
    /// Primary to MultiFactor, as a sign-in with that factor would, and
    /// replaces its credentials. The authentication time stays the sign-in
    /// time. Null, with the session unchanged, when the session is no longer
    /// the one the request started with (started), is restricted (read again
    /// after a lift), is an impersonation or is not Primary, or when the
    /// store does not support the raise.
    /// </summary>
    internal async Task<SessionGrant?> RaiseAfterEnrollmentAsync(
        string accessToken,
        SessionClient client,
        SessionState started,
        StrongAuthenticationMethods method,
        CancellationToken cancellationToken
    )
    {
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        SessionState session = identity.Session;
        if (
            session.Id != started.Id
            || session.Authentication != started.Authentication
            || session.Authentication.Assurance
                != AuthenticationAssurance.Primary
            || session.Actor is not null
            || started.Actor is not null
            || session.Restriction is not null
            || method
                is not (
                    StrongAuthenticationMethods.Totp
                    or StrongAuthenticationMethods.Passkey
                    or StrongAuthenticationMethods.DeviceKey
                )
        )
        {
            return null;
        }
        SessionPrincipal principal = await PrincipalAsync(
            session.Authentication.Subject,
            NativeClientId(client),
            cancellationToken
        );
        if (principal.Restriction is not null)
        {
            return null;
        }
        SessionGrant? grant;
        try
        {
            grant = await store.RaiseSessionAssuranceAsync(
                new(
                    session,
                    client,
                    SecretHash(accessToken),
                    method,
                    NewCredentials(),
                    principal.Policy,
                    clock.GetUtcNow(),
                    _options.AccessLifetime
                ),
                cancellationToken
            );
        }
        catch (NotSupportedException)
        {
            return null;
        }
        if (grant is null)
        {
            return null;
        }
        // The raise ended every credential issued before it, the access
        // token a connection opened with included; the session lives on.
        await PublishAsync(
            session.Authentication.Subject,
            session.Id,
            SessionEndReasons.Raised
        );
        await SecurityEventEmitter.EmitAsync(
            _observers,
            new(
                SecurityEventKind.SessionAssuranceRaised,
                session.Authentication.Subject,
                clock.GetUtcNow()
            )
            {
                Method = method,
            },
            cancellationToken
        );
        return grant with
        {
            Session = Elevated(
                Restrict(grant.Session, principal),
                principal.Policy
            ),
        };
    }

    private async Task<SessionGrant> RefreshCoreAsync(
        string token,
        string requestId,
        SessionClient client,
        Func<
            RefreshAccessContext,
            CancellationToken,
            ValueTask<RefreshAccessOutcome>
        >? access,
        CancellationToken cancellationToken
    )
    {
        ValidateClient(client);
        string hash = SecretHash(token);
        (SessionState state, FactorSeed? factors) = await ReadAsync(
            hash,
            true,
            client,
            cancellationToken
        );
        SessionPrincipal principal = await PrincipalAsync(
            state.Authentication.Subject,
            NativeClientId(client),
            cancellationToken,
            factors
        );
        DateTimeOffset? limit = null;
        ImmutableArray<string> actorRoles = [];
        if (state.Actor is { } actor)
        {
            (limit, SessionPrincipal staff) = await ReauthorizeAsync(
                state,
                actor,
                principal,
                cancellationToken
            );
            actorRoles = staff.Roles;
        }
        RefreshAccessOutcome decided = access is null
            ? RefreshAccessOutcome.Continue
            : await access(
                new(state, principal.Roles, actorRoles),
                cancellationToken
            );
        if (decided == RefreshAccessOutcome.Unavailable)
        {
            throw new StrongAuthenticationException(
                AccessPolicyUnavailableError.DefaultCode
            );
        }
        if (
            decided
            is RefreshAccessOutcome.Revoke
                or RefreshAccessOutcome.RequireMultiFactor
        )
        {
            // The host's policy ended the session: no refresh token of it
            // stays usable, so the client signs in again. The decision is
            // taken, so a client that goes away cannot stop the revoke.
            await EndOwnAsync(
                state,
                SessionEndReasons.AccessPolicy,
                CancellationToken.None
            );
            throw decided == RefreshAccessOutcome.Revoke
                ? Invalid()
                : new StrongAuthenticationException(
                    "Authentication.MfaLoginRequired"
                );
        }
        var request = new SessionRefresh(
            hash,
            SecretHash(requestId),
            _options.ApplicationId,
            client,
            NewCredentials(),
            principal.Policy,
            clock.GetUtcNow(),
            _options.AccessLifetime,
            _options.RefreshLifetime,
            _options.RetryWindow
        )
        {
            AbsoluteLimit = limit,
        };
        SessionGrant? grant = store is ISessionShortcuts shortcuts
            ? await shortcuts.RefreshSessionAsync(
                request,
                state.Authentication.Subject,
                cancellationToken
            )
            : await store.RefreshSessionAsync(request, cancellationToken);
        if (grant is null)
        {
            // The EF store answers null after committing a replay revoke; any
            // null means the session cannot be renewed, so a close is safe.
            await PublishAsync(
                state.Authentication.Subject,
                state.Id,
                SessionEndReasons.Replay
            );
            throw Invalid();
        }
        // A store that ignores the limit must not extend the impersonation.
        if (limit is { } until && grant.Session.AbsoluteExpiresAt > until)
        {
            await EndAsync(grant.Session, cancellationToken);
        }
        SessionState refreshed = grant.Session;
        // After the rotation, as a context the product no longer allows is
        // cleared, so the refresh issues no assertion for it. A grant whose
        // context is not the one access judged (a retry answered with the
        // grant saved before an earlier clear, or a selection made since the
        // read) is cleared too, so no context reaches the grant unjudged.
        if (
            decided == RefreshAccessOutcome.ClearContext
            || access is not null
                && decided != RefreshAccessOutcome.Unjudged
                && refreshed.ContextId is not null
                && refreshed.ContextId != state.ContextId
        )
        {
            await ClearContextAsync(
                refreshed,
                new(refreshed.Profile, refreshed.ClientId, grant.Binding),
                CancellationToken.None
            );
            refreshed = refreshed with { ContextId = null };
        }
        return grant with
        {
            Session = Elevated(
                Restrict(refreshed, principal),
                principal.Policy
            ),
        };
    }

    private async Task<SessionState> ElevateCoreAsync(
        string accessToken,
        SessionClient client,
        string proof,
        Func<ElevateAccessContext, CancellationToken, ValueTask>? access,
        string? stepUpZoneId,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(proof, 128);
        SessionIdentity identity = await AuthenticateAsync(
            accessToken,
            client,
            cancellationToken
        );
        if (identity.Session.Actor is not null)
        {
            throw StrongAuthenticationException.ImpersonationRefused(
                ImpersonationActions.StepUp
            );
        }
        identity.RequireUnrestricted();
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            NativeClientId(client),
            cancellationToken
        );
        // The principal is read again here, so a restriction added since
        // AuthenticateAsync must stop the request before the proof is consumed.
        if (principal.Restriction is not null)
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
        if (principal.Policy.ElevationLifetime is null)
        {
            throw new StrongAuthenticationException(
                "Authentication.ElevationUnavailable"
            );
        }
        if (access is not null)
        {
            await access(
                new(identity.Session, principal.Roles),
                cancellationToken
            );
        }
        SessionState state;
        try
        {
            state = await store.ElevateSessionAsync(
                new(
                    identity.Session,
                    client,
                    AuthenticationRules.Hash(proof),
                    principal.Policy,
                    clock.GetUtcNow()
                )
                {
                    StepUpZoneId = stepUpZoneId,
                },
                cancellationToken
            );
        }
        catch (NotSupportedException)
        {
            throw new StrongAuthenticationException(
                "Authentication.ElevationUnavailable"
            );
        }
        return Elevated(Restrict(state, principal), principal.Policy);
    }

    private async Task<SessionGrant> StartAsync(
        AuthenticationSubject subject,
        string proof,
        string requestId,
        SessionClient client,
        SessionLoginInformation? loginInformation,
        SessionLoginOptions options,
        CancellationToken cancellationToken
    )
    {
        bool persistent = options.Persistent;
        ValidateClient(client);
        SessionRules.ValidateLoginInformation(
            loginInformation,
            clock.GetUtcNow()
        );
        if (loginInformation is not null)
        {
            AccessContextAccessor.AddClientReportedCore(loginInformation);
        }
        (principals as TasselliSessionPrincipalSource)?.SignsIn(subject);
        SessionPrincipal principal = await PrincipalAsync(
            subject,
            NativeClientId(client),
            cancellationToken
        );
        // A restriction the access policy forces (a login that must have a
        // factor and has none) yields to a product restriction only.
        if (
            options.ForcedRestriction is { } forced
            && (
                principal.Restriction is null
                || principal.RestrictionIsCredentialSetup
            )
        )
        {
            principal = principal with
            {
                Restriction = forced,
                RestrictionIsCredentialSetup = true,
            };
        }
        // The cap does not depend on a store honouring Persistent.
        TimeSpan absolute = persistent
            ? _options.AbsoluteLifetime
            : _options.EffectiveTransientLifetime;
        DateTimeOffset started = clock.GetUtcNow();
        if (options.AbsoluteLimit is { } until)
        {
            // A session a remembered factor admitted ends with its grant.
            if (until <= started)
            {
                throw Invalid();
            }
            if (until - started < absolute)
            {
                absolute = until - started;
            }
        }
        SessionGrant grant;
        try
        {
            grant = await store.StartSessionAsync(
                new(
                    subject,
                    _options.ApplicationId,
                    client,
                    SecretHash(proof),
                    SecretHash(requestId),
                    NewCredentials(),
                    principal.Policy,
                    started,
                    _options.AccessLifetime,
                    _options.RefreshLifetime,
                    absolute,
                    _options.RetryWindow,
                    _options.MaximumSessions
                )
                {
                    LoginInformation = loginInformation,
                    Restriction = principal.Restriction,
                    Persistent = persistent,
                    StepUpZoneId = options.StepUpZoneId,
                },
                cancellationToken
            );
        }
        catch (StrongAuthenticationException) when (Probe(subject))
        {
            // Unreachable: Probe only reports and returns false, so the
            // store's own refusal propagates unchanged.
            throw;
        }
        // The backstop: a session the store returned for a decoy, a replayed
        // grant included, is revoked at once and answered as a refused
        // proof. It throws before AfterLoginAsync, so no post-login hook
        // runs, and emits no SecurityEvent.
        if (
            Decoys.TryMatchSubject(
                grant.Session.Authentication.Subject,
                out Guid decoyEntry
            )
        )
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.SessionStart,
                    AuthenticationAttemptOutcome.ProofVerified,
                    clock.GetUtcNow()
                )
                {
                    Subject = grant.Session.Authentication.Subject,
                    Decoy = true,
                    DecoyEntryId = decoyEntry,
                }
            );
            // Unlike the restriction check below, not cancellable and never
            // failing open: a failed revoke is counted and the login is still
            // refused, so the caller never receives the grant.
            try
            {
                await store.RevokeSessionAsync(
                    grant.Session,
                    grant.Session.Id,
                    clock.GetUtcNow(),
                    false,
                    CancellationToken.None
                );
            }
            catch (Exception)
            {
                DecoyRevokeFailures.Add(1);
            }
            throw Invalid();
        }
        // A store that drops the restriction, the transient cap or the
        // limit of a remembered factor must not yield a full session. The transient cap is judged only on a new
        // session: a replay returns the one the first call started, whose
        // options a retry cannot change.
        if (
            principal.Restriction is { } requested
                && (
                    grant.Session.Restriction is null
                    || grant.Session.AbsoluteExpiresAt
                        > grant.Session.CreatedAt + requested.MaximumLifetime
                )
            || !persistent
                && !grant.Replayed
                && grant.Session.AbsoluteExpiresAt
                    > grant.Session.CreatedAt + absolute
            || options.AbsoluteLimit is { } limit
                && grant.Session.AbsoluteExpiresAt > limit
        )
        {
            await EndOwnAsync(grant.Session, null, cancellationToken);
            throw Invalid();
        }
        if (options.Admission is { } admit)
        {
            // The login proof is spent by now, as the decoy backstop above
            // spends it: a refusal revokes the session before any hook, not
            // cancellable and never failing open.
            try
            {
                await admit(grant.Session.Authentication, cancellationToken);
            }
            catch (Exception)
            {
                try
                {
                    await store.RevokeSessionAsync(
                        grant.Session,
                        grant.Session.Id,
                        clock.GetUtcNow(),
                        false,
                        CancellationToken.None
                    );
                }
                catch (Exception)
                {
                    AdmissionRevokeFailures.Add(1);
                }
                throw;
            }
        }
        // The cookie mode follows the request, not the store's echo; a
        // replay keeps the mode of the session it returns.
        return persistent || grant.Replayed
            ? grant
            : grant with
            {
                Session = grant.Session with { Persistent = false },
            };
    }

    // Each hook runs once, awaited in registration order; any failure,
    // including cancellation after the session committed, is counted and
    // the login is answered normally (a replay never reruns it).
    private async Task AfterLoginAsync(
        SessionGrant grant,
        CancellationToken cancellationToken,
        AuthenticationSubject? actor = null
    )
    {
        if (_hooks.Length == 0)
        {
            return;
        }
        LoginFlowScope? flow = _flow;
        var context = new PostLoginContext(
            grant.Session,
            flow?.Method ?? LoginMethods.None
        )
        {
            SecondFactor = flow?.SecondFactor ?? false,
            ExternalIdentity = flow?.ExternalIdentity,
            EmailLinkLogin = flow?.EmailLinkLogin,
            ProductContext = flow?.ProductContext,
            Actor = actor,
        };
        foreach (IPostLoginHook hook in _hooks)
        {
            try
            {
                await hook.OnLoginAsync(context, cancellationToken);
            }
            catch (Exception)
            {
                HookFailures.Add(1);
            }
        }
    }

    // Impersonation start and explicit end only; other sessions report nothing.
    private Task EmitAsync(
        SecurityEventKind kind,
        SessionState session,
        CancellationToken cancellationToken
    ) =>
        session.Actor is not { } actor
            ? Task.CompletedTask
            : SecurityEventEmitter.EmitAsync(
                _observers,
                new(kind, session.Authentication.Subject, clock.GetUtcNow())
                {
                    Actor = actor.Subject,
                    ActorKey = AuthenticationRules.SubjectKey(actor.Subject),
                },
                cancellationToken
            );

    private Task PublishAsync(
        AuthenticationSubject subject,
        Guid? sessionId,
        string reason
    ) =>
        SessionEndPublisher.PublishAsync(
            _sessionEnds,
            new SessionEnd(subject, sessionId, null, clock.GetUtcNow(), reason)
        );

    private Task PublishEndedAsync(IReadOnlyList<EndedImpersonation> ended) =>
        SessionEndPublisher.PublishEndedAsync(
            _sessionEnds,
            ended,
            clock.GetUtcNow()
        );

    private Task EmitEndedAsync(
        IReadOnlyList<EndedImpersonation> ended,
        CancellationToken cancellationToken
    ) =>
        SecurityEventEmitter.EmitEndedAsync(
            _observers,
            ended,
            clock.GetUtcNow(),
            cancellationToken
        );

    private async Task RequireRevocationAsync(
        SessionIdentity identity,
        bool others,
        bool all,
        VerifiedAuthentication? stepUp,
        CancellationToken token
    )
    {
        SessionPrincipal principal = await PrincipalAsync(
            identity.Session.Authentication.Subject,
            AuthenticationPolicyEvaluator.NativeClientId(identity.Session),
            token
        );
        SessionRules.RequirePolicy(
            identity.Session.Authentication,
            principal.Policy,
            clock.GetUtcNow()
        );
        SessionRevocationPolicy policy = principal.Policy.Revocation
            ?? SessionRevocationPolicy.Default;
        if (
            others ? !policy.AllowOthers
            : all ? !policy.AllowAll
            : !policy.AllowIndividual
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.RevocationDenied"
            );
        }
        DateTimeOffset now = clock.GetUtcNow();
        try
        {
            identity.RequireAssurance(
                policy.RequiredAssurance,
                policy.MaximumAuthenticationAge,
                now
            );
        }
        catch (StrongAuthenticationException)
            when (RecentlyProven(identity.Session, stepUp, policy, now)) { }
    }

    // The sign-in is too old: a step-up proof of this subject at the session's
    // security version may stand in for it when it meets the same assurance
    // and age. An elevation window never does, as for the other management
    // operations.
    private static bool RecentlyProven(
        SessionState session,
        VerifiedAuthentication? stepUp,
        SessionRevocationPolicy policy,
        DateTimeOffset now
    ) =>
        stepUp is { } proof
        && proof.Subject == session.Authentication.Subject
        && proof.SecurityVersion == session.Authentication.SecurityVersion
        && Recent(proof.Assurance, proof.AuthenticatedAt, policy, now);

    private static bool Recent(
        AuthenticationAssurance assurance,
        DateTimeOffset authenticatedAt,
        SessionRevocationPolicy policy,
        DateTimeOffset now
    ) =>
        policy.MaximumAuthenticationAge > TimeSpan.Zero
        && authenticatedAt <= now
        && now - authenticatedAt <= policy.MaximumAuthenticationAge
        && AuthenticationRules.Meets(assurance, policy.RequiredAssurance);

    // The staff member must still resolve in the product (not deactivated).
    private async Task<SessionPrincipal> ActorPrincipalAsync(
        AuthenticationSubject subject,
        CancellationToken token
    )
    {
        if (_actor is { } cached && cached.Subject == subject)
        {
            return cached.Principal;
        }
        SessionPrincipal principal = await PrincipalAsync(subject, null, token);
        _actor = (subject, principal);
        return principal;
    }

    // Revokes an impersonation session (ImpersonationEnded rows) and rejects.
    private async Task EndAsync(SessionState state, CancellationToken token)
    {
        await EndOwnAsync(state, SessionEndReasons.Impersonation, token);
        throw Invalid();
    }

    // Ends a session by itself. The EF store tells whether it ended an
    // impersonation, so one that had ended already (another request, a prune)
    // is not reported twice; any other store is taken to have ended it. No
    // reason publishes no session end, for a session nobody received.
    private async Task EndOwnAsync(
        SessionState state,
        string? reason,
        CancellationToken cancellationToken
    )
    {
        IReadOnlyList<EndedImpersonation> ended =
            await store.RevokeSessionReportingAsync(
                state,
                state.Id,
                clock.GetUtcNow(),
                false,
                cancellationToken
            );
        if (reason is not null)
        {
            await PublishAsync(state.Authentication.Subject, state.Id, reason);
        }
        if (store is not ISessionShortcuts || ended.Count > 0)
        {
            await EmitAsync(
                SecurityEventKind.ImpersonationEnded,
                state,
                cancellationToken
            );
        }
    }

    // At refresh the product decides again; no authorizer or a null grant
    // ends the impersonation, a shorter grant caps its absolute expiry.
    private async Task<(
        DateTimeOffset Limit,
        SessionPrincipal Staff
    )> ReauthorizeAsync(
        SessionState state,
        SessionActor actor,
        SessionPrincipal target,
        CancellationToken token
    )
    {
        SessionPrincipal staff;
        try
        {
            staff = await ActorPrincipalAsync(actor.Subject, token);
        }
        catch (StrongAuthenticationException error)
            when (error.Code == "Authentication.InvalidSession")
        {
            await EndAsync(state, token);
            throw;
        }
        ImpersonationGrant? grant =
            _impersonation is null
            || !ImpersonationActions.ValidReason(actor.ReasonCode)
                ? null
                : await _impersonation.AuthorizeAsync(
                    new(
                        actor.Subject,
                        state.Authentication.Subject,
                        _options.ApplicationId,
                        actor.ReasonCode!
                    )
                    {
                        ActorRoles = staff.Roles,
                        TargetRoles = target.Roles,
                    },
                    token
                );
        if (grant is null)
        {
            await EndAsync(state, token);
        }
        TimeSpan lifetime =
            grant!.MaximumLifetime < TimeSpan.FromMinutes(1)
                ? TimeSpan.FromMinutes(1)
            : grant.MaximumLifetime > TimeSpan.FromHours(8)
                ? TimeSpan.FromHours(8)
            : grant.MaximumLifetime;
        if (state.CreatedAt + lifetime <= clock.GetUtcNow())
        {
            await EndAsync(state, token);
        }
        return (state.CreatedAt + lifetime, staff);
    }

    private static string? NativeClientId(SessionClient client) =>
        client.Profile == SessionProfile.Native ? client.ClientId : null;

    // The session, with the factor summary of its account when the EF store
    // and the default principal source are the registered ones. The summary
    // goes to the one PrincipalAsync call that follows, never on the state.
    private async Task<(SessionState State, FactorSeed? Factors)> ReadAsync(
        string tokenHash,
        bool refresh,
        SessionClient client,
        CancellationToken token
    )
    {
        if (
            store is ISessionShortcuts shortcuts
            && principals is TasselliSessionPrincipalSource
        )
        {
            SessionRead read = await shortcuts.ReadSessionWithFactorsAsync(
                tokenHash,
                refresh,
                _options.ApplicationId,
                client,
                clock.GetUtcNow(),
                token
            ) ?? throw Invalid();
            return (
                read.State,
                read.Factors is { } factors
                    ? new(
                        read.State.Authentication.Subject,
                        factors,
                        shortcuts.AccountSource
                    )
                    : null
            );
        }
        SessionState state = await store.ReadSessionAsync(
            tokenHash,
            refresh,
            _options.ApplicationId,
            client,
            clock.GetUtcNow(),
            token
        ) ?? throw Invalid();
        return (state, null);
    }

    // clientId: the native client the session is on, for a device key.
    private async Task<SessionPrincipal> PrincipalAsync(
        AuthenticationSubject subject,
        string? clientId,
        CancellationToken token,
        FactorSeed? factors = null
    )
    {
        if (subject.Authority != _options.Authority)
        {
            throw Invalid();
        }
        SessionPrincipal? value =
            factors is not null
            && principals is TasselliSessionPrincipalSource source
                ? await source.ResolveAsync(
                    subject,
                    _options.ApplicationId,
                    clientId,
                    factors,
                    token
                )
                : await principals.ResolveAsync(
                    subject,
                    _options.ApplicationId,
                    clientId,
                    token
                );
        if (
            value is null
            || value.Subject != subject
            || value.Roles.IsDefault
            || value.Roles.Length > 100
            || value.Roles.Any(role =>
                string.IsNullOrWhiteSpace(role) || role.Length > 128
            )
        )
        {
            throw Invalid();
        }
        SessionRules.ValidatePolicy(value.Policy);
        SessionRules.ValidateRestriction(value.Restriction);
        return value;
    }

    private SessionState Restrict(
        SessionState state,
        SessionPrincipal principal
    )
    {
        if (
            state.Restriction is { } stored
            && (
                !Enum.IsDefined(stored.Kind)
                || stored.ExpiresAt <= clock.GetUtcNow()
            )
        )
        {
            throw Invalid();
        }
        // Inside impersonation the target's own credential setup (which staff
        // cannot perform) is not applied; a product restriction is.
        return
            state.Restriction is null
            && principal.Restriction is { } added
            && !(
                state.Actor is not null
                && principal.RestrictionIsCredentialSetup
            )
            ? state with
            {
                Restriction = new(added.Kind, state.AbsoluteExpiresAt),
            }
            : state;
    }

    // Applies the current policy to a stored window: it can shorten or drop
    // the elevation, never extend it.
    private SessionState Elevated(SessionState state, SessionPolicy policy)
    {
        if (state.Elevation is not { } elevation)
        {
            return state;
        }
        DateTimeOffset now = clock.GetUtcNow();
        DateTimeOffset until =
            policy.ElevationLifetime is { } lifetime
            && elevation.AuthenticatedAt + lifetime < elevation.ExpiresAt
                ? elevation.AuthenticatedAt + lifetime
                : elevation.ExpiresAt;
        return
            state.Restriction is null
            && policy.ElevationLifetime is not null
            && (policy.Methods & elevation.Method) == elevation.Method
            && elevation.AuthenticatedAt <= now
            && until > now
            ? state with
            {
                Elevation = elevation with { ExpiresAt = until },
            }
            : state with
            {
                Elevation = null,
            };
    }

    private static void ValidateClient(SessionClient client)
    {
        if (!Enum.IsDefined(client.Profile))
        {
            throw Invalid();
        }
        AuthenticationRules.Text(client.ClientId, 128);
        SecretHash(client.Binding);
    }

    private static SessionCredentials NewCredentials() =>
        new(
            AuthenticationRules.Token(),
            AuthenticationRules.Token(),
            AuthenticationRules.Token()
        );

    private static string SecretHash(string token)
    {
        if (
            token is null
            || token.Length != 43
            || token.Any(value =>
                !char.IsAsciiLetterOrDigit(value) && value is not ('-' or '_')
            )
        )
        {
            throw Invalid();
        }
        return AuthenticationRules.Hash(token);
    }

    // An exception filter of the session start: a refused proof naming a
    // decoy subject queues a probe report. Always false.
    private bool Probe(AuthenticationSubject subject)
    {
        if (Decoys.TryMatchSubject(subject, out Guid decoyEntry))
        {
            Decoys.Report(
                new(
                    AuthenticationAttemptMethod.SessionStart,
                    AuthenticationAttemptOutcome.Rejected,
                    clock.GetUtcNow()
                )
                {
                    Subject = subject,
                    Decoy = true,
                    DecoyEntryId = decoyEntry,
                }
            );
        }
        return false;
    }

    private static StrongAuthenticationException Invalid() =>
        new("Authentication.InvalidSession");
}

/// <summary>The ImpersonationRefusedError action names Tasselli answers in an impersonation session.</summary>
public static class ImpersonationActions
{
    public const string StepUp = "tasselli.step-up";
    public const string Nested = "tasselli.impersonation.nested";
    public const string FactorManagement = "tasselli.factor-management";
    public const string Password = "tasselli.password";
    public const string SessionRevocation = "tasselli.session-revocation";
    public const string SessionListing = "tasselli.session-listing";
    public const string LoginProviderUnlink = "tasselli.login-provider-unlink";
    public const string EmailConfirmation = "tasselli.email-confirmation";
    public const string ActionConfirmation = "tasselli.action-confirmation";
    public const string AccessAdministration = "tasselli.access-administration";

    /// <summary>The issue of a personal token or a machine client, which would outlive the impersonation.</summary>
    public const string CredentialIssue = "tasselli.credential-issue";

    internal static bool ValidReason(string? value) =>
        value is { Length: >= 1 and <= 64 }
        && value.All(item =>
            char.IsAsciiLetterOrDigit(item) || item is '.' or '_' or '-'
        );
}

public static class SessionRules
{
    public static void ValidatePolicy(SessionPolicy policy)
    {
        if (
            !Enum.IsDefined(policy.RequiredAssurance)
            || policy.LoginRequiredAssurance is { } login
                && !Enum.IsDefined(login)
            || policy.MaximumAuthenticationAge <= TimeSpan.Zero
            || policy.MaximumAuthenticationAge > TimeSpan.FromDays(90)
            || policy.Revocation is { } revocation
                && (
                    !Enum.IsDefined(revocation.RequiredAssurance)
                    || revocation.MaximumAuthenticationAge <= TimeSpan.Zero
                    || revocation.MaximumAuthenticationAge
                        > TimeSpan.FromDays(90)
                )
            || policy.ElevationLifetime is { } elevation
                && (
                    elevation < TimeSpan.FromMinutes(1)
                    || elevation > SessionPolicy.MaximumElevationLifetime
                )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            );
        }
    }

    public static void ValidateRestriction(SessionRestrictionPolicy? value)
    {
        if (
            value is not null
            && (
                !Enum.IsDefined(value.Kind)
                || value.MaximumLifetime < TimeSpan.FromMinutes(1)
                || value.MaximumLifetime > TimeSpan.FromDays(1)
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidPolicy"
            );
        }
    }

    public static void ValidateLoginInformation(
        SessionLoginInformation? value,
        DateTimeOffset now
    )
    {
        if (value is null)
        {
            return;
        }
        foreach (
            (string? text, int limit) in new[]
            {
                (value.UserAgent, 512),
                (value.DeviceName, 100),
                (value.ClientVersion, 64),
            }
        )
        {
            if (
                text is not null
                && (
                    string.IsNullOrWhiteSpace(text)
                    || text.Length > limit
                    || text.Any(char.IsControl)
                )
            )
            {
                throw new StrongAuthenticationException(
                    "Authentication.InvalidLoginInformation"
                );
            }
        }
        if (
            value.IpAddress is not null
            && !System.Net.IPAddress.TryParse(value.IpAddress, out _)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidLoginInformation"
            );
        }
        if (
            value.Location is { } location
            && (
                !location.ConsentReported
                || !double.IsFinite(location.Latitude)
                || !double.IsFinite(location.Longitude)
                || !double.IsFinite(location.AccuracyMeters)
                || location.Latitude is < -90 or > 90
                || location.Longitude is < -180 or > 180
                || location.AccuracyMeters is < 0 or > 100000
                || location.CapturedAt > now.AddMinutes(5)
                || location.CapturedAt < now.AddDays(-1)
                || location.ConsentReference is { } reference
                    && (
                        string.IsNullOrWhiteSpace(reference)
                        || reference.Length > 128
                        || reference.Any(char.IsControl)
                    )
            )
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.InvalidLoginInformation"
            );
        }
    }

    public static void RequirePolicy(
        SessionAuthentication proof,
        SessionPolicy policy,
        DateTimeOffset now
    )
    {
        ValidatePolicy(policy);
        if (
            !(
                proof.Assurance == AuthenticationAssurance.Recovery
                && policy.AllowRecoverySessions
            )
                && !AuthenticationRules.Meets(
                    proof.Assurance,
                    policy.RequiredAssurance
                )
            || proof.Method == StrongAuthenticationMethods.None
            || (policy.Methods & proof.Method) != proof.Method
            || proof.AuthenticatedAt > now
            || AgeEndsAt(proof, policy.MaximumAuthenticationAge) <= now
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.ReauthenticationRequired"
            );
        }
    }

    public static void RequireLoginPolicy(
        SessionAuthentication proof,
        SessionPolicy policy,
        DateTimeOffset now
    )
    {
        RequirePolicy(proof, policy, now);
        if (
            policy.LoginRequiredAssurance is { } required
            && !(
                proof.Assurance == AuthenticationAssurance.Recovery
                && policy.AllowRecoverySessions
            )
            && !AuthenticationRules.Meets(proof.Assurance, required)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            );
        }
    }

    // The first instant at which the session is refused whatever its client
    // does: its absolute expiry, the expiry of its restriction or the age of
    // its sign-in. The idle expiry is left out, as a refresh moves it.
    internal static DateTimeOffset EndsAt(
        SessionState session,
        TimeSpan maximumAge
    )
    {
        DateTimeOffset end = AgeEndsAt(session.Authentication, maximumAge);
        if (session.AbsoluteExpiresAt < end)
        {
            end = session.AbsoluteExpiresAt;
        }
        return
            session.Restriction is { } restriction
            && restriction.ExpiresAt < end
            ? restriction.ExpiresAt
            : end;
    }

    // A sign-in exactly as old as the maximum still passes, so the first
    // refused instant is one tick later.
    private static DateTimeOffset AgeEndsAt(
        SessionAuthentication proof,
        TimeSpan maximumAge
    ) => proof.AuthenticatedAt + maximumAge + TimeSpan.FromTicks(1);
}

public static class InteractiveSessionRegistration
{
    public static IServiceCollection AddInteractiveSessions(
        this IServiceCollection services,
        Action<InteractiveSessionOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configure);
        services.TryAddSingleton(TimeProvider.System);
        services
            .AddOptions<InteractiveSessionOptions>()
            .Configure(configure)
            .Validate(
                options => options.IsValid(),
                "Configure session authority and lifetimes."
            )
            .ValidateOnStart();
        services.TryAddScoped<LoginFlowScope>();
        services.AddScoped<InteractiveSessionService>();
        DecoyGate.AddTo(services);
        return services;
    }
}
