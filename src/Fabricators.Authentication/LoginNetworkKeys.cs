using System.Collections.Immutable;
using Fabricators.Application.Security.ActionLimits;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication;

/// <summary>
/// The network attempt keys Foundation's login paths use (password login,
/// email link request, passkey login), for Foundation's own honeypot worker.
/// Registered by AddFoundationIdentity.
/// </summary>
public sealed class LoginNetworkKeys
{
    private readonly IOptions<PasswordCredentialOptions> _passwords;
    private readonly IOptions<FoundationIdentityOptions> _identity;

    /// <summary>Reads the limits from the password and identity options.</summary>
    public LoginNetworkKeys(
        IOptions<PasswordCredentialOptions> passwords,
        IOptions<FoundationIdentityOptions> identity
    )
    {
        ArgumentNullException.ThrowIfNull(passwords);
        ArgumentNullException.ThrowIfNull(identity);
        _passwords = passwords;
        _identity = identity;
    }

    /// <summary>
    /// The keys the login paths acquire for networkPartition, equal key by
    /// key; empty for a missing or anonymous partition, whose budgets are
    /// never spent from outside a login.
    /// </summary>
    public ImmutableArray<ActionLimitKey> For(string networkPartition)
    {
        string? network = PasswordCredentialService.Network(networkPartition);
        if (network is null)
        {
            return [];
        }
        string partition = AuthenticationRules.Hash(network);
        FoundationIdentityOptions identity = _identity.Value;
        return
        [
            PasswordCredentialService.Key(
                "password.network",
                partition,
                _passwords.Value.NetworkLimit
            ),
            PasswordCredentialService.Key(
                "email-link.network",
                partition,
                identity.EmailLink.NetworkLimit
            ),
            PasswordCredentialService.Key(
                "passkey.login.network",
                partition,
                identity.PasskeyLoginNetworkLimit
            ),
        ];
    }
}
