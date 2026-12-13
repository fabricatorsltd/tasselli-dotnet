namespace Tasselli.Authentication.Access;

// The deterministic fold of every matching decision: the strongest outcome
// wins, among RequireFreshStepUp the shortest age, and ties break the same
// way whatever the order of the input.
internal static class AccessFold
{
    public static AccessDecision Fold(
        IReadOnlyCollection<AccessDecision> matches
    )
    {
        if (matches.Count == 0)
        {
            return AccessDecision.Allowed;
        }
        // A block is in memory and refused before any resolution, so a block
        // that matched wins even when something else could not be read.
        AccessDecision[] blocks =
        [
            .. matches.Where(match =>
                match.Reason == AccessReason.Block && !match.Unavailable
            ),
        ];
        if (blocks.Length > 0)
        {
            return Winner(blocks);
        }
        // Otherwise a policy that could not be read wins over everything: the
        // answer is 503 at every point and nothing is revoked.
        AccessDecision[] unavailable =
        [
            .. matches.Where(match => match.Unavailable),
        ];
        if (unavailable.Length > 0)
        {
            return Winner(unavailable);
        }
        AccessOutcome outcome = matches.Max(match => match.Outcome);
        if (outcome == AccessOutcome.Allow)
        {
            return AccessDecision.Allowed;
        }
        IEnumerable<AccessDecision> winners = matches.Where(match =>
            match.Outcome == outcome
        );
        if (outcome == AccessOutcome.RequireFreshStepUp)
        {
            TimeSpan shortest = winners.Min(match =>
                match.StepUpMaximumAge!.Value
            );
            winners = winners.Where(match =>
                match.StepUpMaximumAge == shortest
            );
        }
        return Winner([.. winners]);
    }

    // Among equal winners: a block, then a country, then the lowest rule id
    // by ordinal comparison, then the zone, then the country level with the
    // host (null) before a tenant, so the audit row is stable.
    private static AccessDecision Winner(AccessDecision[] candidates) =>
        candidates
            .OrderBy(Rank)
            .ThenBy(candidate => candidate.RuleId, StringComparer.Ordinal)
            .ThenBy(candidate => candidate.ZoneId, StringComparer.Ordinal)
            .ThenBy(candidate => candidate.Country, StringComparer.Ordinal)
            .ThenBy(
                candidate => candidate.CountryTenantId,
                StringComparer.Ordinal
            )
            .First();

    private static int Rank(AccessDecision decision) =>
        decision.Reason switch
        {
            AccessReason.Block => 0,
            AccessReason.Country => 1,
            _ => 2,
        };
}
