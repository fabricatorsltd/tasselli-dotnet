using Fabricators.Application.Auditing;

namespace Fabricators.Auditing;

/// <summary>
/// A chain source the hosted sealer seals. The Records stream registers one;
/// the access stream registers its own over the identity tables.
/// </summary>
public sealed class AuditSealingTarget(IAuditChainSource source)
{
    public IAuditChainSource Source { get; } =
        source ?? throw new ArgumentNullException(nameof(source));
}

/// <summary>Periodic checks the hosted sealer runs (orphans, rejected pending rows).</summary>
public interface IAuditMaintenance
{
    Task MaintainAsync(CancellationToken cancellationToken);
}
