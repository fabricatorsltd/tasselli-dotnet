using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication;

// What the access check of a refresh decided (RFC 0002, Session behavior when
// the address changes). The callback evaluates, counts and audits; the
// service acts on the outcome before anything rotates, except ClearContext,
// which it applies after the rotation.
internal enum RefreshAccessOutcome
{
    // Nothing refuses the refresh.
    Continue = 0,

    // A tenant Deny, or a tenant factor on a session below MultiFactor: the
    // session keeps working and loses its selected context.
    ClearContext = 1,

    // A host Deny: the session ends, the refresh answers InvalidSession.
    Revoke = 2,

    // A host RequireMultiFactor on a session below MultiFactor that is not
    // SetupRequired: the session ends, the refresh answers MfaLoginRequired.
    RequireMultiFactor = 3,

    // The policy could not be read, or the evaluated row of a refresh that
    // would rotate could not be written: 503, nothing rotates, nothing is
    // revoked.
    Unavailable = 4,

    // Nothing was judged (the re-evaluation is off and no remembered factor
    // admitted the session): the refresh goes on as with no callback.
    Unjudged = 5,
}

// The session a refresh is about, after the principal read and the
// impersonation re-authorization. Roles are the subject's; ActorRoles are the
// staff member's in an impersonation session and empty otherwise.
internal sealed record RefreshAccessContext(
    SessionState Session,
    ImmutableArray<string> Roles,
    ImmutableArray<string> ActorRoles
)
{
    internal string? ContextId => Session.ContextId;

    internal AuthenticationSubject? Actor => Session.Actor?.Subject;
}

// The session /elevate is about, after the principal read and before the
// proof is consumed.
internal sealed record ElevateAccessContext(
    SessionState Session,
    ImmutableArray<string> Roles
);
