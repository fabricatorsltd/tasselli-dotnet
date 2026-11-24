using System.Collections.Immutable;
using System.Text.Json.Serialization;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Detection;

/// <summary>Trusted host configuration of the security drill. ToString is redacted.</summary>
public sealed class DrillOptions
{
    /// <summary>Enables the drill; it still runs only in Development or an allowed environment.</summary>
    public bool Enabled { get; set; }

    /// <summary>The drill token key; at least 32 random bytes.</summary>
    public ImmutableArray<byte> Key { get; set; } = [];

    /// <summary>Environments besides Development where the drill may run; never Production.</summary>
    public ImmutableArray<string> AllowedEnvironments { get; set; } = [];

    /// <summary>How long a run waits for every expected alert to be delivered.</summary>
    public TimeSpan DeliveryTimeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>Redacted.</summary>
    public override string ToString() => "[drill options]";
}

/// <summary>Fires every drillable rule and waits for the alerts.</summary>
public interface ISecurityDrill
{
    /// <summary>Runs the drill through client, which reaches the host's own pipeline.</summary>
    Task<DrillReport> RunAsync(
        DrillRequest request,
        HttpClient client,
        CancellationToken cancellationToken
    );
}

/// <summary>One drill run. ToString is redacted.</summary>
public sealed record DrillRequest(Guid RunId)
{
    /// <summary>Includes the staff reset and impersonation steps.</summary>
    public bool IncludeStaffSteps { get; init; } = true;

    /// <summary>Redacted.</summary>
    public override string ToString() => "[drill request]";
}

/// <summary>The result of a drill run, also the JSON body of the drill route. ToString is redacted.</summary>
public sealed record DrillReport(
    Guid RunId,
    bool Passed,
    ImmutableArray<DrillStepResult> Steps
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[drill report]";
}

/// <summary>One drill step. ToString is redacted.</summary>
public sealed record DrillStepResult(
    string Rule,
    DrillStepStatus Status,
    string? Reason
)
{
    /// <summary>Redacted.</summary>
    public override string ToString() => "[drill step result]";
}

/// <summary>The outcome of a drill step; serialized by name.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<DrillStepStatus>))]
public enum DrillStepStatus
{
    /// <summary>The expected alert was delivered to every routed sink.</summary>
    Passed = 1,

    /// <summary>The expected alert was not delivered in time.</summary>
    Failed = 2,

    /// <summary>The step cannot run on this host; Reason says why.</summary>
    Skipped = 3,
}

/// <summary>
/// Host port for the impersonation step: a dedicated test staff account,
/// never a real person, admitted by the host's impersonation authorizer only
/// for drill decoys. Throws outside the drill's environment gate.
/// </summary>
public interface IDrillStaffSessionSource
{
    /// <summary>The staff session, grant and actor key for one impersonation attempt.</summary>
    ValueTask<(
        SessionIdentity Actor,
        ImpersonationGrant Grant,
        string ActorKey
    )> GetAsync(CancellationToken cancellationToken);
}
