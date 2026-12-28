using System.Collections.Immutable;
using System.Security.Claims;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.Security;

namespace Tasselli.Integrations.Tests;

// The binder of the guide `mcp`, "Scopes of a tool": change both together.
public sealed class McpGuideScopesTests
{
    [Theory]
    // A personal or service credential.
    [InlineData("tasselli:credential_id=1 scope=a scope=b", "a b")]
    [InlineData("tasselli:credential_id=1", "")]
    // An API key.
    [InlineData("tasselli:key_id=1 tasselli:scope=a", "a")]
    [InlineData("tasselli:key_id=1 scope=a", "")]
    // A session has no scopes, unless the principal also has a credential.
    [InlineData("tasselli:session_id=1", null)]
    [InlineData("tasselli:session_id=1 tasselli:key_id=1", "")]
    [InlineData("tasselli:session_id=1 tasselli:credential_id=1", "")]
    // Anything else.
    [InlineData("sub=1 scope=a", "")]
    [InlineData("", "")]
    public void OnlyASessionIsLeftWithoutAListOfScopes(
        string claims,
        string? granted
    )
    {
        var principal = new ClaimsPrincipal(
            new ClaimsIdentity(
                claims
                    .Split(' ', StringSplitOptions.RemoveEmptyEntries)
                    .Select(claim => claim.Split('='))
                    .Select(claim => new Claim(claim[0], claim[1])),
                "test"
            )
        );

        ImmutableArray<string>? scopes = ScopesOf(principal);

        Assert.Equal(
            granted,
            scopes is { } list ? string.Join(' ', list) : null
        );
    }

    private static ImmutableArray<string>? ScopesOf(ClaimsPrincipal principal)
    {
        bool Has(string type) =>
            principal.HasClaim(claim => claim.Type == type);
        ImmutableArray<string> Values(string type) =>
            [.. principal.FindAll(type).Select(claim => claim.Value)];

        if (Has(CredentialHttpDefaults.IdClaim))
        {
            return Values(CredentialHttpDefaults.ScopeClaim);
        }
        if (Has(TasselliClaimTypes.KeyId))
        {
            return Values(TasselliClaimTypes.Scope);
        }
        return Has(InteractiveSessionDefaults.SessionIdClaim) ? null : [];
    }
}
