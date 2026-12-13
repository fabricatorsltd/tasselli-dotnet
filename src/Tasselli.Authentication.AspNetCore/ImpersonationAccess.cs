using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The second StepUp evaluation of POST /impersonation/{profile} (RFC 0002,
// Composition with existing policy): the route's assurance wrapper already
// evaluated the staff alone; this one knows the target. It runs after both
// principals are read and before the product's authorizer or any session is
// created. A host that does not register AddTasselliAccess gets no evaluation
// and behaves as before.
internal static class ImpersonationAccess
{
    /// <summary>
    /// Evaluates the StepUp point for the staff member who starts an
    /// impersonation of the target: the request's subject is the target with
    /// its roles, the actor the staff with theirs, and the host rules are
    /// matched against both role sets (the strictest outcome applies). No
    /// tenant applies at start, so tenant rules do not match. Throws
    /// Authentication.AccessDenied for a Deny, Authentication.StepUpRequired
    /// when a factor outcome asks for more than the staff authentication
    /// (proof, else elevation, else login) has, and
    /// Authentication.AccessPolicyUnavailable for an unreadable policy or a
    /// factor outcome the staff meets whose row cannot be written. A factor
    /// outcome asks the multi-factor level and, for RequireFreshStepUp, the
    /// rule's age, with the floor the route's assurance wrapper raised folded
    /// in; it raises the same floor for the rest of the request. Writes the
    /// AccessEvaluated row of a decision that is not Allow against the staff
    /// member.
    /// </summary>
    internal static async Task RequireStartAsync(
        HttpContext http,
        SessionState session,
        SessionPrincipal staff,
        SessionPrincipal target,
        SessionAuthentication staffAuthentication
    )
    {
        AccessGateFeature? gate = http.RequireAccessGate();
        if (gate is null)
        {
            return;
        }
        IServiceProvider services = http.RequestServices;
        CancellationToken cancellationToken = http.RequestAborted;
        AccessDecision decision;
        try
        {
            decision = gate.Faulted
                ? StepUpAccess.Failed()
                : (
                    await AccessSessionRequest.DecideAsync(
                        services,
                        AccessSessionRequest.Build(
                            AccessPoint.StepUp,
                            target.Subject,
                            gate.Address,
                            target.Roles,
                            staff.Subject,
                            staff.Roles
                        ),
                        default,
                        cancellationToken
                    )
                ).Host;
        }
        catch (OperationCanceledException)
            when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
#pragma warning disable CA1031 // A policy that cannot be read refuses the request; it never lets it through.
        catch (Exception)
#pragma warning restore CA1031
        {
            decision = StepUpAccess.Failed();
        }
        AccessTelemetry.Decision(AccessPoint.StepUp, decision);
        StepUpAccess.Observe(services, decision);
        var evaluated = new StepUpAccess.Evaluated(decision, null);
        if (StepUpAccess.Refusal(decision) is { } refusal)
        {
            await StepUpAccess.AuditAsync(
                http,
                session,
                AccessPoint.StepUp,
                evaluated,
                false
            );
            throw refusal;
        }
        if (StepUpAccess.Floor(decision) is not { } floor)
        {
            return;
        }
        AuthenticationActorScope scope =
            services.GetRequiredService<AuthenticationActorScope>();
        // RequireMultiFactor asks the level (its age is a day, which no
        // session outlives) and RequireFreshStepUp the rule's age too, over
        // the floor the wrapper raised for the staff alone.
        AssuranceRequirement required = AssuranceFold
            .Fold([(scope.Floor, true), (floor, true)])
            .Requirement!;
        DateTimeOffset now = (
            services.GetService<TimeProvider>() ?? TimeProvider.System
        ).GetUtcNow();
        bool met = StepUpAccess.Fresh(
            staffAuthentication,
            required.Level,
            required.MaximumAge,
            now
        );
        // Unmet refuses whether or not its row was written; met goes on only
        // once it is.
        if (
            !await StepUpAccess.AuditAsync(
                http,
                session,
                AccessPoint.StepUp,
                evaluated,
                met
            ) && met
        )
        {
            throw AccessGateExtensions.Unavailable();
        }
        if (!met)
        {
            throw new StrongAuthenticationException(
                "Authentication.StepUpRequired"
            );
        }
        scope.RaiseFloor(floor);
    }
}
