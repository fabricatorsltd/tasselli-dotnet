namespace Tasselli.Authentication.Access;

// The longer step-up age of one request (RFC 0002, Weaker: longer step-up
// inside a zone), built by the host's access check when every condition
// holds: the folded host and tenant decision is Allow, the tenant accepts
// relaxations, the request is inside a listed zone and no impersonation,
// remembered factor or recovery is in play. Each instant names the
// authentication it may be applied to, so an authentication that is not the
// one recorded in the zone (a proof the request redeemed) is measured against
// the normal age. Only the assurance check of an endpoint reads it. It lifts
// the age of the host policy only when that age is the configured
// StepUpMaximumAge or more: a host authority that asks less keeps its own.
internal sealed record ZoneStepUpAge(
    TimeSpan MaximumAge,
    TimeSpan StepUpMaximumAge,
    DateTimeOffset? SessionAuthenticatedAt,
    DateTimeOffset? ElevationAuthenticatedAt
)
{
    // The tenant the access decision was made for: context of the audit row
    // of a check that relied on this age, never read by the check itself.
    internal string? TenantId { get; init; }
}
