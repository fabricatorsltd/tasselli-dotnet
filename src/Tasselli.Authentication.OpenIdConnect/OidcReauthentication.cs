using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class OidcLoginBridge
{
    internal const string ReauthenticationProperty =
        "tasselli.oidc.reauthentication";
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
        // Required, never assumed: without the provider's own sign-in time a
        // proof could not say how fresh it is. Entra ID sends it only as an
        // optional claim, so name the cause for the operator.
        if (identity.ProviderAuthenticatedAt is null)
        {
            LogAuthTimeMissing(
                http.RequestServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger<OidcLoginBridge>(),
                provider.Id
            );
            throw Rejected();
        }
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
            || binding.Subject.UserId == Guid.Empty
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

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Provider reauthentication with {ProviderId} refused: the ID token has no auth_time claim. Configure the provider to send it; for Microsoft Entra ID, add the optional claim auth_time to the ID token of the app registration."
    )]
    private static partial void LogAuthTimeMissing(
        ILogger logger,
        string providerId
    );

    private static bool HashValue(string? value) =>
        value is { Length: 64 } && value.All(char.IsAsciiHexDigit);
}
