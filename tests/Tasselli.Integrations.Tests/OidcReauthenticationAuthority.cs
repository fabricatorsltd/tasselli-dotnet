using System.Collections.Concurrent;
using Fabricators.Application.Security.OpenIdConnect;

namespace Fabricators.Integrations.Tests;

internal sealed class OidcReauthenticationAuthority
    : IOidcReauthenticationAuthority
{
    private readonly ConcurrentDictionary<string, byte> _completed = new();
    public OidcReauthenticationContext? Expected { get; set; }
    public bool SessionActive { get; set; } = true;
    public bool RejectCompletion { get; set; }
    public ConcurrentBag<ValidatedOidcReauthentication> Verifications { get; } =
    [];

    public Task AuthorizeAsync(
        OidcReauthenticationContext context,
        CancellationToken cancellationToken
    )
    {
        if (!SessionActive || context != Expected)
        {
            throw new InvalidOperationException(
                "private-session-admission-detail"
            );
        }
        return Task.CompletedTask;
    }

    public async Task CompleteAsync(
        ValidatedOidcReauthentication verification,
        CancellationToken cancellationToken
    )
    {
        await AuthorizeAsync(verification.Binding, cancellationToken);
        if (RejectCompletion || !_completed.TryAdd(verification.Intent.Id, 0))
        {
            throw new InvalidOperationException("private-completion-detail");
        }
        Verifications.Add(verification);
    }
}
