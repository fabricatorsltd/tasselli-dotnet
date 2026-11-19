using System.Collections.Immutable;

namespace Fabricators.Application.Security.StrongAuthentication;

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
}

/// <summary>Product request to issue a restricted session whose absolute lifetime is capped at MaximumLifetime (1 minute to 1 day).</summary>
public sealed record SessionRestrictionPolicy(
    SessionRestrictionKind Kind,
    TimeSpan MaximumLifetime
);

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
}

/// <summary>Product-owned current user/role/policy lookup. Null denies admission.</summary>
public interface ISessionPrincipalSource
{
    Task<SessionPrincipal?> ResolveAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    );
}

public sealed record SessionAuthentication(
    AuthenticationSubject Subject,
    StrongAuthenticationMethods Method,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    long SecurityVersion,
    long SessionVersion
);

/// <summary>A short window opened by a fresh step-up proof on one session. It never changes the session's own authentication time or assurance.</summary>
public sealed record SessionElevation(
    StrongAuthenticationMethods Method,
    AuthenticationAssurance Assurance,
    DateTimeOffset AuthenticatedAt,
    DateTimeOffset ExpiresAt,
    long SecurityVersion,
    long SessionVersion,
    long CredentialVersion
);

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
    public override string ToString() => "[session grant]";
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
);

/// <summary>Store request to consume a step-up proof bound to the session and open an elevation window.</summary>
public sealed record SessionElevationRequest(
    SessionState Session,
    SessionClient Client,
    string ProofHash,
    SessionPolicy Policy,
    DateTimeOffset Now
)
{
    public override string ToString() => "[session elevation request]";
}

public sealed record SessionIdentity(
    SessionState Session,
    ImmutableArray<string> Roles
)
{
    /// <summary>For hosts that call InteractiveSessionService directly instead of the FoundationSession handler.</summary>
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

    /// <summary>Consumes the matching step-up completion and stores the elevation in one transaction. A retry with the consumed proof returns the current state without writing.</summary>
    Task<SessionState> ElevateSessionAsync(
        SessionElevationRequest request,
        CancellationToken cancellationToken
    ) =>
        throw new NotSupportedException(
            "The store must implement session elevation."
        );

    Task<int> PruneSessionsAsync(
        DateTimeOffset now,
        int batchSize,
        CancellationToken cancellationToken
    );
}
