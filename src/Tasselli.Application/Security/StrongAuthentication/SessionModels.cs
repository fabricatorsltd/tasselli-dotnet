using System.Collections.Immutable;
using System.Text.Json.Serialization;

namespace Tasselli.Application.Security.StrongAuthentication;

public enum SessionProfile
{
    Browser,
    Native,
}

public sealed record SessionClient(
    SessionProfile Profile,
    string ClientId,
    string Binding
)
{
    public override string ToString() => "[session client]";
}

public sealed record SessionPolicy(
    AuthenticationAssurance RequiredAssurance,
    StrongAuthenticationMethods Methods,
    TimeSpan MaximumAuthenticationAge
)
{
    public static TimeSpan MaximumElevationLifetime { get; } =
        TimeSpan.FromMinutes(15);

    public SessionRevocationPolicy? Revocation { get; init; }

    /// <summary>Additional admission requirement for new sessions only.</summary>
    public AuthenticationAssurance? LoginRequiredAssurance { get; init; }

    /// <summary>Explicit degraded recovery sessions; products must restrict sensitive operations.</summary>
    public bool AllowRecoverySessions { get; init; }

    /// <summary>Window opened by a fresh step-up proof on the session, 1 to 15 minutes from the proof's authentication time; null disables elevation.</summary>
    public TimeSpan? ElevationLifetime { get; init; }
}

public sealed record SessionRevocationPolicy(
    AuthenticationAssurance RequiredAssurance,
    TimeSpan MaximumAuthenticationAge,
    bool AllowIndividual = true,
    bool AllowOthers = true,
    bool AllowAll = true
)
{
    public static SessionRevocationPolicy Default { get; } =
        new(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(10));
}

public enum SessionRestrictionKind
{
    SetupRequired = 1,
    EnrollmentOnly = 2,

    /// <summary>The password no longer meets the policy under PasswordPolicyEnforcement.RequireChangeAtLogin.</summary>
    PasswordChangeRequired = 3,
}

/// <summary>Product request to issue a restricted session whose absolute lifetime is capped at MaximumLifetime (1 minute to 1 day).</summary>
public sealed record SessionRestrictionPolicy(
    SessionRestrictionKind Kind,
    TimeSpan MaximumLifetime
)
{
    /// <summary>Session policy of a principal under this product restriction; TasselliSessionPrincipalSource uses it in place of the policy it builds from the options. It may only tighten that policy, field by field; a looser or invalid one denies admission. Null keeps the options policy.</summary>
    public SessionPolicy? Policy { get; init; }
}

/// <summary>A restriction persisted with the session; refresh keeps it and only an explicit server-side lift removes it.</summary>
public sealed record SessionRestriction(
    SessionRestrictionKind Kind,
    DateTimeOffset ExpiresAt
);

public sealed record SessionPrincipal(
    AuthenticationSubject Subject,
    ImmutableArray<string> Roles,
    SessionPolicy Policy
)
{
    /// <summary>Restricts new sessions; on existing sessions it can add a restriction but never removes a persisted one.</summary>
    public SessionRestrictionPolicy? Restriction { get; init; }

    /// <summary>True only when TasselliSessionPrincipalSource derived Restriction itself (SetupRequired or PasswordChangeRequired); an impersonation session ignores such a restriction, never a product one.</summary>
    public bool RestrictionIsCredentialSetup { get; init; }
}

/// <summary>Product-owned current user/role/policy lookup. Null denies admission.</summary>
public interface ISessionPrincipalSource
{
    Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    );

    /// <summary>The lookup for a session of the native client clientId (null for a browser session), which the session service calls. A device key counts for MFA only on the client that owns it, so a source that judges it overrides this; the default ignores the client.</summary>
    Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        string? clientId,
        CancellationToken cancellationToken
    ) => ResolveAsync(subject, applicationId, cancellationToken);
}

public sealed record SessionAuthentication(
    AuthenticationSubject Subject,
    StrongAuthenticationMethods Method,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    long SecurityVersion,
    long SessionVersion
)
{
    /// <summary>RFC 0002: the id of the remembered factor that admitted this login without a second factor; null for every other session. The session then reports MultiFactor with Method set to the remembered factor kind, and AuthenticatedAt is the older of the primary time and the instant the factor was verified. Refresh, tenant MFA and /state read it; it is stored inside the protected authentication, so no column exists for it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public Guid? RememberedFactorId { get; init; }

    /// <summary>The host zone the remembered factor was granted in. Set exactly when RememberedFactorId is.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RememberedFactorZoneId { get; init; }

    /// <summary>The fingerprint of the networks of that zone when the grant was issued; a refresh that finds another one ends the session.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RememberedFactorZoneFingerprint { get; init; }

    /// <summary>RFC 0002: the host zone listed in ZoneStepUp.Zones that every step of the login was inside, recorded so a later step-up inside the same zone may use the longer age. Null when the login was outside every listed zone, its steps disagreed, no listed zone exists, or a remembered factor or a recovery code admitted it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? StepUpZoneId { get; init; }
}

/// <summary>A short window opened by a fresh step-up proof on one session. It never changes the session's own authentication time or assurance.</summary>
public sealed record SessionElevation(
    StrongAuthenticationMethods Method,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset ExpiresAt,
    long SecurityVersion,
    long SessionVersion,
    long CredentialVersion
)
{
    /// <summary>RFC 0002: the host zone listed in ZoneStepUp.Zones the request that opened this window was inside; null when it was outside every listed zone or no zone is listed.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ZoneId { get; init; }
}

public sealed record SessionState(
    Guid Id,
    string ApplicationId,
    SessionProfile Profile,
    string ClientId,
    string BindingHash,
    SessionAuthentication Authentication,
    DateTimeOffset CreatedAt,
    DateTimeOffset AbsoluteExpiresAt,
    DateTimeOffset RefreshExpiresAt,
    DateTimeOffset? RevokedAt
)
{
    public SessionLoginInformation? LoginInformation { get; init; }

    /// <summary>Expiry of the access or refresh token presented to ReadSessionAsync, depending on the read; null when unknown.</summary>
    public DateTimeOffset? TokenExpiresAt { get; init; }

    public SessionRestriction? Restriction { get; init; }

    /// <summary>Current elevation window; null when none is open, the session is restricted or the policy disables elevation.</summary>
    public SessionElevation? Elevation { get; init; }

    /// <summary>False for a "do not remember me" login: browser cookies are written without Expires. Sessions stored without the flag read as true.</summary>
    public bool Persistent { get; init; } = true;

    /// <summary>The selected product context (team) id; a selection, never proof of membership.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ContextId { get; init; }

    /// <summary>The staff subject in an impersonation session; null otherwise.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public SessionActor? Actor { get; init; }
}

/// <summary>One live session of a subject, as IInteractiveSessionStore.ListSessionsAsync returns it. LastRefreshedAt is the instant the session last issued credentials: its creation, or its latest refresh.</summary>
public sealed record SessionListEntry(
    Guid Id,
    SessionProfile Profile,
    string ClientId,
    DateTimeOffset CreatedAt,
    DateTimeOffset LastRefreshedAt,
    DateTimeOffset AbsoluteExpiresAt,
    DateTimeOffset RefreshExpiresAt
)
{
    /// <summary>True for the session that asked for the list.</summary>
    public bool Current { get; init; }

    /// <summary>False for a "do not remember me" login.</summary>
    public bool Persistent { get; init; } = true;

    /// <summary>True for an impersonation session that staff holds on this account; the staff subject is not disclosed.</summary>
    public bool Impersonation { get; init; }

    /// <summary>The login information stored with the session, null when none was captured or it cannot be read.</summary>
    public SessionLoginInformation? LoginInformation { get; init; }

    public override string ToString() => "[session list entry]";
}

public sealed record SessionGrant(
    string AccessToken,
    string RefreshToken,
    string Binding,
    DateTimeOffset AccessExpiresAt,
    DateTimeOffset RefreshExpiresAt,
    SessionState Session
)
{
    /// <summary>True when the store answered a retried login from its receipt instead of starting a session. Never stored, and not part of the grant's equality.</summary>
    [JsonIgnore]
    public bool Replayed { get; init; }

    public bool Equals(SessionGrant? other) =>
        other is not null
        && AccessToken == other.AccessToken
        && RefreshToken == other.RefreshToken
        && Binding == other.Binding
        && AccessExpiresAt == other.AccessExpiresAt
        && RefreshExpiresAt == other.RefreshExpiresAt
        && Session == other.Session;

    public override int GetHashCode() =>
        HashCode.Combine(
            AccessToken,
            RefreshToken,
            Binding,
            AccessExpiresAt,
            RefreshExpiresAt,
            Session
        );

    public override string ToString() => "[session grant]";
}

/// <summary>Per-login session options.</summary>
public sealed record SessionLoginOptions
{
    /// <summary>False caps the session at InteractiveSessionOptions.TransientAbsoluteLifetime and writes browser-session cookies.</summary>
    public bool Persistent { get; init; } = true;

    // Set by the login routes of this package only. A restriction the access
    // policy forces on a login that has no second factor to ask for.
    internal SessionRestrictionPolicy? ForcedRestriction { get; init; }

    // The ZoneStepUp zone every step of the login was inside, from the login
    // flow or the passkey login route of this package.
    internal string? StepUpZoneId { get; init; }

    // Runs after the store started the session and before the post-login
    // hooks, with the session's authentication (its subject and the
    // assurance of the spent proof); a throw revokes the session and answers
    // as the throw does.
    internal Func<
        SessionAuthentication,
        CancellationToken,
        Task
    >? Admission { get; init; }

    // Set by the login flow of this package only. The latest absolute expiry
    // the session may have: the expiry of the remembered factor that
    // admitted the login.
    internal DateTimeOffset? AbsoluteLimit { get; init; }
}

public sealed record SessionCredentials(
    string AccessToken,
    string RefreshToken,
    string Binding
)
{
    public override string ToString() => "[session credentials]";
}

public sealed record SessionStart(
    AuthenticationSubject Subject,
    string ApplicationId,
    SessionClient Client,
    string ProofHash,
    string RequestHash,
    SessionCredentials Credentials,
    SessionPolicy Policy,
    DateTimeOffset Now,
    TimeSpan AccessLifetime,
    TimeSpan RefreshLifetime,
    TimeSpan AbsoluteLifetime,
    TimeSpan RetryWindow,
    int MaximumSessions
)
{
    public SessionLoginInformation? LoginInformation { get; init; }

    public SessionRestrictionPolicy? Restriction { get; init; }

    /// <summary>Stored with the session; the service has already capped AbsoluteLifetime for a transient login.</summary>
    public bool Persistent { get; init; } = true;

    /// <summary>The ZoneStepUp zone the login was inside, recorded on SessionAuthentication.StepUpZoneId. The store drops it for a login a remembered factor or a recovery code admitted.</summary>
    public string? StepUpZoneId { get; init; }
}

public sealed record SessionRefresh(
    string TokenHash,
    string RequestHash,
    string ApplicationId,
    SessionClient Client,
    SessionCredentials Credentials,
    SessionPolicy Policy,
    DateTimeOffset Now,
    TimeSpan AccessLifetime,
    TimeSpan RefreshLifetime,
    TimeSpan RetryWindow
)
{
    /// <summary>Shortens the session's absolute expiry to this instant when earlier (an impersonation grant renewed with a shorter lifetime); never extends it.</summary>
    public DateTimeOffset? AbsoluteLimit { get; init; }
}

/// <summary>Store request to consume a step-up proof bound to the session and open an elevation window.</summary>
public sealed record SessionElevationRequest(
    SessionState Session,
    SessionClient Client,
    string ProofHash,
    SessionPolicy Policy,
    DateTimeOffset Now
)
{
    /// <summary>The ZoneStepUp zone the request was inside, recorded on SessionElevation.ZoneId.</summary>
    public string? StepUpZoneId { get; init; }

    public override string ToString() => "[session elevation request]";
}

/// <summary>Store request to raise a Primary session to MultiFactor after a factor enrollment proven in it, keeping its authentication time, and to replace every credential it issued.</summary>
public sealed record SessionAssuranceRaise(
    SessionState Session,
    SessionClient Client,
    string AccessTokenHash,
    StrongAuthenticationMethods Method,
    SessionCredentials Credentials,
    SessionPolicy Policy,
    DateTimeOffset Now,
    TimeSpan AccessLifetime
)
{
    public override string ToString() => "[session assurance raise]";
}

public sealed record SessionIdentity(
    SessionState Session,
    ImmutableArray<string> Roles
)
{
    // The staff actor's roles of an impersonation session, for the access
    // check of each request; empty otherwise.
    internal ImmutableArray<string> ActorRoles { get; init; } = [];

    // The first instant the session service refuses this session under the
    // policy that admitted it; null when the service did not judge one.
    internal DateTimeOffset? EndsAt { get; init; }

    /// <summary>For hosts that call InteractiveSessionService directly instead of the TasselliSession handler.</summary>
    public void RequireUnrestricted()
    {
        if (Session.Restriction is not null)
        {
            throw new StrongAuthenticationException(
                "Authentication.SessionRestricted"
            );
        }
    }

    public void RequireAssurance(
        AuthenticationAssurance required,
        TimeSpan maximumAge,
        DateTimeOffset now
    )
    {
        SessionAuthentication proof = Session.Authentication;
        if (
            maximumAge <= TimeSpan.Zero
            || proof.AuthenticatedAt > now
            || now - proof.AuthenticatedAt > maximumAge
            || !AssuranceMeets(proof.Assurance, required)
        )
        {
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            );
        }
    }

    private static bool AssuranceMeets(
        AuthenticationAssurance actual,
        AuthenticationAssurance required
    ) =>
        required switch
        {
            AuthenticationAssurance.None => true,
            AuthenticationAssurance.Primary => actual
                is AuthenticationAssurance.Primary
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.MultiFactor => actual
                is AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            AuthenticationAssurance.PhishingResistant => actual == required,
            AuthenticationAssurance.Recovery => actual
                is AuthenticationAssurance.Recovery
                    or AuthenticationAssurance.MultiFactor
                    or AuthenticationAssurance.PhishingResistant,
            _ => false,
        };
}

public interface IInteractiveSessionStore
{
    /// <summary>Trusted directory/security-event hook; never bind this operation to anonymous input.</summary>
    Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    /// <summary>InvalidateSubjectAsync that records the trusted operator or service as the audit actor key.</summary>
    Task InvalidateSubjectAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string actorKey,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement actor-keyed subject invalidation."
        );

    /// <summary>
    /// InvalidateSubjectAsync (the actor-keyed overload when actorKey is not
    /// null) that returns the impersonation sessions it ended, of the subject
    /// as target or started by it as staff; none for a replayed eventId. The default calls InvalidateSubjectAsync and returns none.
    /// </summary>
    async Task<
        IReadOnlyList<EndedImpersonation>
    > InvalidateSubjectReportingAsync(
        AuthenticationSubject subject,
        Guid eventId,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    )
    {
        if (actorKey is null)
        {
            await InvalidateSubjectAsync(
                subject,
                eventId,
                now,
                cancellationToken
            );
        }
        else
        {
            await InvalidateSubjectAsync(
                subject,
                eventId,
                now,
                actorKey,
                cancellationToken
            );
        }
        return [];
    }

    Task<SessionGrant> StartSessionAsync(
        SessionStart request,
        CancellationToken cancellationToken
    );

    Task<SessionGrant?> RefreshSessionAsync(
        SessionRefresh request,
        CancellationToken cancellationToken
    );

    Task<SessionState?> ReadSessionAsync(
        string tokenHash,
        bool refresh,
        string applicationId,
        SessionClient client,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );

    Task RevokeSessionAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    );

    Task RevokeOtherSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement other-session revocation."
        );

    /// <summary>
    /// RevokeSessionAsync that returns the impersonation sessions it ended:
    /// the revoked impersonation sessions of the initiator's account and, with
    /// all, those the account started as staff. The default calls
    /// RevokeSessionAsync and returns none.
    /// </summary>
    async Task<IReadOnlyList<EndedImpersonation>> RevokeSessionReportingAsync(
        SessionState initiator,
        Guid targetSessionId,
        DateTimeOffset now,
        bool all,
        CancellationToken cancellationToken
    )
    {
        await RevokeSessionAsync(
            initiator,
            targetSessionId,
            now,
            all,
            cancellationToken
        );
        return [];
    }

    /// <summary>
    /// RevokeOtherSessionsAsync that returns the impersonation sessions it
    /// ended, of the account as target or started by it as staff. The
    /// default calls RevokeOtherSessionsAsync and returns none.
    /// </summary>
    async Task<
        IReadOnlyList<EndedImpersonation>
    > RevokeOtherSessionsReportingAsync(
        SessionState initiator,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        await RevokeOtherSessionsAsync(initiator, now, cancellationToken);
        return [];
    }

    /// <summary>
    /// The live sessions of the initiator's account in the initiator's
    /// application: not revoked, within both the idle and the absolute
    /// lifetime, on the account's current security and session versions, and
    /// for an impersonation session with the staff account still current.
    /// The initiator comes first, then the others newest first; at most limit
    /// (1 to 100) entries. A row whose login information cannot be read is
    /// listed without it.
    /// </summary>
    Task<IReadOnlyList<SessionListEntry>> ListSessionsAsync(
        SessionState initiator,
        DateTimeOffset now,
        int limit,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session listing."
        );

    /// <summary>
    /// Those of the named sessions (1 to 100) that belong to the subject and
    /// are live, by the rule of ListSessionsAsync, with neither a restriction
    /// nor an impersonation; in no fixed order. AddTasselliApprovalPush wakes
    /// a phone only while the session of its handle is one of them.
    /// </summary>
    Task<IReadOnlyList<Guid>> FindLiveSessionsAsync(
        AuthenticationSubject subject,
        IReadOnlyCollection<Guid> sessionIds,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement the search of live sessions."
        );

    /// <summary>Trusted transition that removes a persisted restriction without extending the session lifetime. False when none was stored.</summary>
    Task<bool> LiftSessionRestrictionAsync(
        SessionState session,
        DateTimeOffset now,
        string? actorKey,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session restriction lifting."
        );

    /// <summary>
    /// Starts an impersonation session for request.Target in one transaction:
    /// a receipt keyed by the actor session and request hash replays the first
    /// grant; otherwise the target account is locked, the actor session must
    /// be current against the actor account, the target session records the
    /// actor account versions, and the actor session is revoked. Never counted
    /// toward MaximumSessions.
    /// </summary>
    Task<SessionGrant> StartImpersonationAsync(
        ImpersonationStart request,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement impersonation sessions."
        );

    /// <summary>Writes the selected context id (null clears it) on a current session and returns the session.</summary>
    Task<SessionState> SelectSessionContextAsync(
        SessionState session,
        SessionClient client,
        string? contextId,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session context selection."
        );

    /// <summary>Consumes the matching step-up completion and stores the elevation in one transaction. A retry with the consumed proof returns the current state without writing. A completion whose AccountChange is set is an account change proof and is never consumed here.</summary>
    Task<SessionState> ElevateSessionAsync(
        SessionElevationRequest request,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session elevation."
        );

    /// <summary>
    /// Trusted transition after a factor enrollment proven in the session:
    /// raises it from Primary to MultiFactor, keeps its method and
    /// authentication time, ends every token it issued and issues new ones,
    /// in one transaction. Null, with nothing written, when the session is no
    /// longer the one the request read (authentication, versions, access
    /// token), is restricted, is an impersonation, the account has no factor
    /// of that method or the raised session would not meet request.Policy.
    /// </summary>
    Task<SessionGrant?> RaiseSessionAssuranceAsync(
        SessionAssuranceRaise request,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session assurance raising."
        );

    Task<int> PruneSessionsAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    );
}

// The session store of this package, which revokes the remembered factors of
// a subject with every session of it when its context maps the table, and
// with the other sessions all but the one the device that asked presents.
internal interface IRememberedFactorSessionStore
{
    Task<IReadOnlyList<EndedImpersonation>> RevokeOtherSessionsKeepingAsync(
        SessionState initiator,
        string? keptSecretHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    );
}
