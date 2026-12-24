using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Authentication.AspNetCore;

// The StepUp point of action confirmation (RFC 0002, Composition with
// existing policy): challenge issuance and POST /action-confirmations/verify
// evaluate the tenant the action's Resolve admitted, or the selected context
// without one, before they create a row, spend an attempt or redeem a proof.
// The ticket check calls it only on an endpoint of RequireTasselliTenant, and
// the consume never does. A host that does not register AddTasselliAccess gets
// no evaluation and behaves as before.
internal static class ActionConfirmationAccess
{
    // The longest age an access entry can ask; Raise clamps the rule's own.
    private static readonly TimeSpan Longest = TimeSpan.FromDays(1);

    /// <summary>
    /// The StepUp decision for an action of the tenant, or null when the host
    /// does not use access. The subject is a member of the tenant: Resolve
    /// admitted it, and the challenge row recorded it. A factor outcome
    /// raises the floor of the request's AuthenticationActorScope, so every
    /// later assurance check of the request is held to the rule as well.
    /// proof: the request carries a step-up proof it may redeem. Throws
    /// Authentication.AccessDenied for a Deny and
    /// Authentication.AccessPolicyUnavailable when the gate did not run, the
    /// policy cannot be read or the row of a factor outcome cannot be
    /// written, before anything is created, spent or redeemed. ticket: the
    /// request carries a verified ticket, whose verification counts as the
    /// factor an outcome asks, so no floor is raised.
    /// </summary>
    internal static async Task<StepUpAccess.Evaluated?> EvaluateAsync(
        HttpContext http,
        SessionHttpIdentityFeature feature,
        string? tenantId,
        bool proof,
        bool ticket = false
    )
    {
        StepUpAccess.Evaluated? evaluated = await StepUpAccess.EvaluateAsync(
            http,
            feature,
            AccessPoint.StepUp,
            tenantId,
            TenantMember.Admitted,
            TenantAccess.Marked(http) is { } marked
            && marked.TenantId == tenantId
                ? marked.Facts
                : null,
            http.RequestAborted
        );
        if (evaluated is null)
        {
            return null;
        }
        await StepUpAccess.StepAsync(
            http,
            feature.Identity.Session,
            evaluated,
            proof || ticket
        );
        if (!ticket && StepUpAccess.Floor(evaluated.Decision) is { } floor)
        {
            http.RequestServices.GetRequiredService<AuthenticationActorScope>()
                .RaiseFloor(floor);
        }
        return evaluated;
    }

    /// <summary>
    /// The action's requirement with the decision folded in as one more
    /// entry: RequireMultiFactor raises the level and RequireFreshStepUp also
    /// shortens the age, so an action that asks for no assurance gets the
    /// rule's. Any other outcome returns the requirement unchanged.
    /// </summary>
    internal static (
        AssuranceRequirement? Requirement,
        bool AllowElevation
    ) Fold(
        AssuranceRequirement? requirement,
        bool allowElevation,
        AccessDecision decision
    )
    {
        if (
            decision.Outcome
            is not (
                AccessOutcome.RequireMultiFactor
                or AccessOutcome.RequireFreshStepUp
            )
        )
        {
            return (requirement, allowElevation);
        }
        // An action without a requirement folds to the rule's alone: the
        // weakest base takes only the rule's entry and keeps the action's
        // own elevation setting.
        return requirement is null
            ? StepUpAccess.Raise(
                new AssuranceRequirement(
                    AuthenticationAssurance.Primary,
                    Longest
                ),
                allowElevation,
                decision
            )
            : StepUpAccess.Raise(requirement, allowElevation, decision);
    }
}
