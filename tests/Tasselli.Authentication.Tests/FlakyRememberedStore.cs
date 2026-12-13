using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The remembered factor store of a host, with reads and rejection rows that
// can be made to fail.
internal sealed class FlakyRememberedStore : IRememberedFactorStore
{
    private EfRememberedFactorStore<PasswordContext> _inner = null!;

    public bool FailFind { get; set; }

    public bool FailRejected { get; set; }

    public void Register(IServiceCollection services) =>
        services.AddSingleton<IRememberedFactorStore>(provider =>
        {
            _inner = new EfRememberedFactorStore<PasswordContext>(
                provider.GetRequiredService<
                    IDbContextFactory<PasswordContext>
                >(),
                provider.GetRequiredService<IAuthenticationStateProtector>(),
                time: provider.GetRequiredService<TimeProvider>()
            );
            return this;
        });

    public Task<RememberedFactorGrant> IssueAsync(
        RememberedFactorIssue issue,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => _inner.IssueAsync(issue, now, cancellationToken);

    public Task<RememberedFactorGrant?> FindAsync(
        string secretHash,
        CancellationToken cancellationToken = default
    ) =>
        FailFind
            ? throw new InvalidOperationException("The store is down.")
            : _inner.FindAsync(secretHash, cancellationToken);

    public Task<RememberedFactorGrant?> FindByIdAsync(
        Guid id,
        CancellationToken cancellationToken = default
    ) => _inner.FindByIdAsync(id, cancellationToken);

    public Task<bool> RecordUsedAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => _inner.RecordUsedAsync(grant, now, cancellationToken);

    public Task RecordRejectedAsync(
        RememberedFactorGrant grant,
        RememberedFactorRejection reason,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) =>
        FailRejected
            ? throw new InvalidOperationException("The store is down.")
            : _inner.RecordRejectedAsync(grant, reason, now, cancellationToken);

    public Task<bool> RevokeAsync(
        RememberedFactorGrant grant,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => _inner.RevokeAsync(grant, now, cancellationToken);

    public Task<int> RevokeAllAsync(
        AuthenticationSubject subject,
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => _inner.RevokeAllAsync(subject, now, cancellationToken);

    public Task<int> PurgeAsync(
        DateTimeOffset now,
        CancellationToken cancellationToken = default
    ) => _inner.PurgeAsync(now, cancellationToken);
}
