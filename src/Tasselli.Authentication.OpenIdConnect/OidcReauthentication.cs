using Fabricators.Application.Security.OpenIdConnect;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Fabricators.Authentication.OpenIdConnect;

public sealed partial class OidcLoginBridge
{
    internal const string ReauthenticationProperty =
        "foundation.oidc.reauthentication";
    private static readonly TimeSpan ReauthenticationSkew =
        TimeSpan.FromSeconds(30);

    internal static bool IsReauthentication(
        AuthenticationProperties? properties
    ) =>
        properties?.Items.TryGetValue(
            ReauthenticationProperty,
            out string? value
        ) == true
        && value == "1";

    private static async Task AuthorizeReauthenticationAsync(
        HttpContext http,
        OidcProvider provider,
        OidcLoginContext context
    )
    {
        if (
            !provider.SupportsReauthentication
            || http.RequestServices.GetService<IOidcReauthenticationAuthority>()
                is not { } authority
        )
        {
            throw new InvalidOperationException(
                "Authentication.ReauthenticationUnavailable"
            );
        }
        OidcReauthenticationContext binding = RequireReauthenticationBinding(
            context
        );
        await authority.AuthorizeAsync(binding, http.RequestAborted);
    }

    private async Task CompleteReauthenticationAsync(
        HttpContext http,
        OidcProvider provider,
        OidcLoginIntent intent,
        OidcExternalIdentity identity
    )
    {
        await AuthorizeReauthenticationAsync(http, provider, intent.Context);
        OidcReauthenticationContext binding = RequireReauthenticationBinding(
            intent.Context
        );
        DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
        if (
            !string.Equals(
                binding.Issuer,
                identity.Issuer,
                StringComparison.Ordinal
            )
            || !string.Equals(
                binding.ExternalSubject,
                identity.Subject,
                StringComparison.Ordinal
            )
            || identity.ProviderAuthenticatedAt is not { } at
            || at < intent.CreatedAt - ReauthenticationSkew
            || at > now + ReauthenticationSkew
            || now - at > binding.MaximumAuthenticationAge
        )
        {
            throw Rejected();
        }
        IOidcReauthenticationAuthority authority =
            http.RequestServices.GetRequiredService<IOidcReauthenticationAuthority>();
        await authority.CompleteAsync(
            new(
                intent,
                identity,
                binding,
                (at > now ? now : at).ToUniversalTime()
            ),
            http.RequestAborted
        );
    }

    private static OidcReauthenticationContext RequireReauthenticationBinding(
        OidcLoginContext context
    )
    {
        OidcReauthenticationContext binding = context.Reauthentication
            ?? throw Rejected();
        if (
            binding.Subject is null
            || !Text(binding.Subject.Authority, 128)
            || !Text(binding.Subject.UserId, 256)
            || binding.SessionId == Guid.Empty
            || !HashValue(binding.SessionBindingHash)
            || !HashValue(binding.ActionBinding)
            || !Text(binding.ExternalSubject, 256)
            || !Uri.TryCreate(binding.Issuer, UriKind.Absolute, out Uri? issuer)
            || issuer.Scheme != Uri.UriSchemeHttps
            || issuer.UserInfo.Length != 0
            || issuer.Query.Length != 0
            || issuer.Fragment.Length != 0
            || binding.MaximumAuthenticationAge <= TimeSpan.Zero
            || binding.MaximumAuthenticationAge > TimeSpan.FromDays(1)
        )
        {
            throw Rejected();
        }
        return binding;
    }

    private static bool HashValue(string? value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
}
