using System.Collections.Immutable;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Integrations.Tests;

internal sealed class IdentityFactsSource : IAuthenticationFactsSource
{
    public Dictionary<
        AuthenticationSubject,
        AuthenticationPrincipalFacts?
    > Principals { get; } = [];

    public Dictionary<string, AuthenticationTenantFacts> Tenants { get; } =
        new(StringComparer.Ordinal);

    public int PrincipalCalls { get; private set; }

    public int TenantCalls { get; private set; }

    public Exception? Failure { get; set; }

    public Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    )
    {
        PrincipalCalls++;
        if (Failure is not null)
        {
            return Task.FromException<AuthenticationPrincipalFacts?>(Failure);
        }
        return Task.FromResult(
            applicationId == "test-product"
                ? Principals.GetValueOrDefault(subject)
                : null
        );
    }

    public Task<AuthenticationFacts?> GetAsync(
        AuthenticationSubject subject,
        string applicationId,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            Principals.GetValueOrDefault(subject) is { } principal
                ? new AuthenticationFacts(principal)
                : null
        );

    public Task<AuthenticationTenantFacts?> GetTenantAsync(
        AuthenticationSubject subject,
        string applicationId,
        string tenantId,
        CancellationToken cancellationToken
    )
    {
        TenantCalls++;
        return Task.FromResult(Tenants.GetValueOrDefault(tenantId));
    }
}
