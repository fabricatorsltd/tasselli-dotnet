using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.Access;

// The effective assurance of a session in a tenant (RFC 0002, The remembered
// factor inside a zone, Tenants). A host relaxation never applies in a tenant
// that did not opt in: a session a remembered factor admitted counts as
// Primary there, below MultiFactor, so every tenant MFA check, tenant entry
// and tenant step-up of the request asks for a live factor. With no tenant it
// is the MultiFactor the host gave it. A tenant whose opt-in cannot be read,
// and a host with AllowTenantRelaxation off, are tenants that did not opt in.
// Only the session's own login assurance changes: a proof redeemed on the
// request is a live factor and still counts. An access decision that is not
// Allow voids the relaxation whatever the tenant says; the access points
// apply that on top of this (StepUpAccess, SessionAccess, StateAccess).
internal sealed class RelaxedAssurance
{
    private readonly IAccessTenantSnapshots? _tenants;
    private readonly AccessPolicySnapshot? _snapshot;

    internal RelaxedAssurance(
        IAccessTenantSnapshots? tenants,
        AccessPolicySnapshot? snapshot
    )
    {
        _tenants = tenants;
        _snapshot = snapshot;
    }

    internal static void Register(IServiceCollection services) =>
        services.TryAddScoped(provider => new RelaxedAssurance(
            provider.GetService<IAccessTenantSnapshots>(),
            provider.GetService<AccessPolicySnapshot>()
        ));

    /// <summary>Whether the tenant accepts host relaxations: the host allows tenants to opt in and the tenant did. False for a tenant that cannot be read.</summary>
    internal async ValueTask<bool> AppliesAsync(
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        if (
            _snapshot is not { AllowTenantRelaxation: true }
            || _tenants is null
        )
        {
            return false;
        }
        try
        {
            return await _tenants.GetAsync(tenantId, cancellationToken)
                is { RelaxationsApply: true };
        }
        catch (Exception error) when (error is not OperationCanceledException)
        {
            return false;
        }
    }

    /// <summary>The assurance the session's own login has in the tenant; the login's assurance when no tenant applies or the session was not admitted by a remembered factor.</summary>
    internal async ValueTask<AuthenticationAssurance> InTenantAsync(
        SessionAuthentication login,
        string? tenantId,
        CancellationToken cancellationToken
    ) =>
        login.RememberedFactorId is null
        || string.IsNullOrEmpty(tenantId)
        || await AppliesAsync(tenantId, cancellationToken)
            ? login.Assurance
            : AuthenticationAssurance.Primary;
}
