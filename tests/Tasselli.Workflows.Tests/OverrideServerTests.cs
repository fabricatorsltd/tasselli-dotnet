using Tasselli.Integrations.Tests;

namespace Tasselli.Workflows.Tests;

// The scenarios of OverrideTests on PostgreSQL, or on SQL Server.
[Trait("Category", "Postgres")]
public sealed class OverrideServerTests
{
    [PostgresFact]
    public Task The_reason_is_only_in_the_audit_entry() =>
        OverrideScenarios.The_reason_is_only_in_the_audit_entry(server: true);

    [PostgresFact]
    public Task A_reason_that_nobody_needs_is_not_kept() =>
        OverrideScenarios.A_reason_that_nobody_needs_is_not_kept(server: true);

    [PostgresFact]
    public Task A_rollback_takes_the_reason_back() =>
        OverrideScenarios.A_rollback_takes_the_reason_back(server: true);

    [PostgresFact]
    public Task Of_two_overrides_one_is_kept() =>
        OverrideScenarios.Of_two_overrides_one_is_kept(server: true);
}
