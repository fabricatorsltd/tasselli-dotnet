using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Kernel.Net;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class OidcLoginBridge(
    IOidcLoginIntentStore intents,
    IOidcLoginCompletion completion,
    TimeProvider clock
)
{
    private const string IntentProperty = "tasselli.oidc.intent";
    private const string OriginProperty = "tasselli.oidc.origin";
    private const string CookiePrefix = "__Host-tasselli.oidc.";
    private static readonly object IdentityKey = new();
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(5);

    /// <summary>
    /// Call from a CSRF-protected product POST with a trusted, currently authorized
    /// context. Linking must already require fresh authentication. No endpoint or
    /// anonymous user/context binding is registered by this package.
    /// </summary>
    public Task BeginAsync(
        HttpContext http,
        OidcProvider provider,
        OidcLoginContext context
    ) => BeginAsync(http, provider, context, OidcBeginOptions.Default);

    /// <summary>
    /// Like the overload without options, which passes the defaults, and with a say in
    /// whether the provider shows the account chooser.
    /// </summary>
    public async Task BeginAsync(
        HttpContext http,
        OidcProvider provider,
        OidcLoginContext context,
        OidcBeginOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(options);
        provider.Validate();
        Uri origin = PublicOrigin(http, provider);
        ValidateContext(context);
        await OidcImpersonation.RefuseLinkAsync(http, context);
        if (
            !HttpMethods.IsPost(http.Request.Method)
            || http.Request.Headers.Origin.Count != 1
            || http.Request.Headers.Origin.ToString()
                != origin.GetLeftPart(UriPartial.Authority)
            || !http.Request.HasJsonContentType()
        )
        {
            throw Rejected();
        }

        bool choose = ChoosesAccount(
            options,
            context,
            provider.SupportsAccountChoice
        );
        DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
        bool reauth = context.Purpose == OidcLoginPurpose.Reauthenticate;
        if (reauth)
        {
            await AuthorizeReauthenticationAsync(http, provider, context);
        }
        else if (context.Reauthentication is not null)
        {
            throw Rejected();
        }
        string id = RandomSecret();
        string binding = RandomSecret();
        await intents.CreateAsync(
            new(id, provider.Id, Hash(binding), context, now, now + Lifetime),
            http.RequestAborted
        );
        SecureResponse(http);
        http.Response.Cookies.Append(
            CookiePrefix + id,
            binding,
            Cookie(now + Lifetime)
        );
        AuthenticationProperties properties =
            reauth
            && provider.ReauthenticationFreshness
                == OidcReauthenticationFreshness.FreshLogin
                ? new OpenIdConnectChallengeProperties
                {
                    Prompt = "login",
                    MaxAge = TimeSpan.Zero,
                }
                : new AuthenticationProperties();
        properties.Items[IntentProperty] = id;
        properties.Items[OriginProperty] = origin.AbsoluteUri;
        if (reauth)
        {
            properties.Items[ReauthenticationProperty] = "1";
        }
        if (choose)
        {
            properties.Items[AccountChoiceProperty] = "1";
        }
        await http.ChallengeAsync(provider.Scheme, properties);
    }

    internal static void ValidateCallback(
        HttpContext http,
        OidcProvider provider
    )
    {
        SecureResponse(http);
        RequireOrigin(http, provider);
        if (http.Request.ContentLength > CallbackBody.Maximum)
        {
            throw Rejected();
        }
        if (
            provider.Profile == OidcProviderProfile.Apple
                ? !HttpMethods.IsPost(http.Request.Method)
                    || !http.Request.HasFormContentType
                : !HttpMethods.IsGet(http.Request.Method)
        )
        {
            throw Rejected();
        }
    }

    internal void ReadIdentity(
        TokenValidatedContext context,
        OidcProvider provider
    )
    {
        context.HttpContext.Items[IdentityKey] = ReadIdentity(
            context.Principal ?? throw Rejected(),
            context.SecurityToken.Issuer,
            provider
        );
    }

    internal async Task CompleteAsync(
        TicketReceivedContext context,
        OidcProvider provider
    )
    {
        try
        {
            await CompleteTicketAsync(context, provider);
        }
        finally
        {
            ProviderTokenItem.Drop(context.HttpContext);
        }
    }

    internal async Task CompleteTicketAsync(
        TicketReceivedContext context,
        OidcProvider provider
    )
    {
        HttpContext http = context.HttpContext;
        bool reauth = IsReauthentication(context.Properties);
        ValidateCallback(http, provider);
        ValidateFlowOrigin(http, provider, context.Properties);
        if (
            context.Properties is null
            || !context.Properties.Items.TryGetValue(
                IntentProperty,
                out string? id
            )
            || id is null
            || !Secret(id)
            || RequestCookies.Single(
                http.Request.Headers.Cookie,
                CookiePrefix + id
            )
                is not { } binding
            || !Secret(binding)
            || http.Items[IdentityKey] is not OidcExternalIdentity identity
            || identity.ProviderId != provider.Id
        )
        {
            throw Rejected();
        }
        DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
        OidcLoginIntent intent = await ConsumeAsync(
            id,
            provider.Id,
            Hash(binding),
            now,
            http.RequestAborted
        ) ?? throw Rejected();
        http.Response.Cookies.Delete(CookiePrefix + id, Cookie(now));
        if (
            intent.Id != id
            || intent.ProviderId != provider.Id
            || intent.BrowserBindingHash != Hash(binding)
            || intent.CreatedAt > now + ExternalLoginRules.ClockSkew
            || intent.ExpiresAt <= now
            || intent.ExpiresAt - intent.CreatedAt > Lifetime
            || !Enum.IsDefined(intent.Context.Purpose)
            || !Text(intent.Context.ContextId, 256)
            || !LocalPath(intent.Context)
        )
        {
            throw Rejected();
        }

        // TicketReceived runs after the handler's complete protocol validation.
        // Never sign a provider principal into the product's application session.
        if (intent.Context.Purpose == OidcLoginPurpose.Reauthenticate)
        {
            if (!reauth)
            {
                throw Rejected();
            }
            await CompleteReauthenticationAsync(
                http,
                provider,
                intent,
                identity
            );
        }
        else
        {
            if (reauth || intent.Context.Reauthentication is not null)
            {
                throw Rejected();
            }
            await completion.CompleteAsync(
                new(intent, identity),
                http.RequestAborted
            );
            await ProviderTokenCapture.DeliverAsync(
                http,
                clock,
                provider.TokenRetention,
                ProviderAccountKey.Of(identity),
                intent.Context
            );
        }
        context.HandleResponse();
        http.Response.Redirect(
            OidcReturnPaths.ToLocation(intent.Context.ReturnPath)
        );
    }

    internal static Task FailAsync(
        HttpContext http,
        bool reauthentication = false
    )
    {
        SecureResponse(http);
        http.Response.StatusCode = reauthentication
            ? StatusCodes.Status403Forbidden
            : StatusCodes.Status401Unauthorized;
        return http.Response.WriteAsJsonAsync(
            new
            {
                code = reauthentication
                    ? "Authentication.ReauthenticationRejected"
                    : "Authentication.ExternalRejected",
                traceId = OidcTraceId.Get(http),
            },
            http.RequestAborted
        );
    }

    internal static Uri PublicOrigin(HttpContext http, OidcProvider provider) =>
        new OidcBffOptions(provider.PublicOrigin, provider.PublicPathBase)
        {
            AdditionalPublicOrigins = provider.AdditionalPublicOrigins,
        }.ResolvePublicOrigin(http);

    internal static void ValidateFlowOrigin(
        HttpContext http,
        OidcProvider provider,
        AuthenticationProperties? properties
    )
    {
        if (
            properties?.Items.TryGetValue(OriginProperty, out string? origin)
                != true
            || origin != PublicOrigin(http, provider).AbsoluteUri
        )
        {
            throw Rejected();
        }
    }

    internal static void SecureResponse(HttpContext http)
    {
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.Pragma = "no-cache";
        http.Response.Headers["Referrer-Policy"] = "no-referrer";
    }

    // The clock of the node that began the sign-in may be ahead, and every store
    // refuses an intent of the future.
    private async Task<OidcLoginIntent?> ConsumeAsync(
        string id,
        string providerId,
        string bindingHash,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) =>
        await intents.TryConsumeAsync(
            id,
            providerId,
            bindingHash,
            now,
            cancellationToken
        )
        ?? await intents.TryConsumeAsync(
            id,
            providerId,
            bindingHash,
            now + ExternalLoginRules.ClockSkew,
            cancellationToken
        );

    private OidcExternalIdentity ReadIdentity(
        ClaimsPrincipal principal,
        string issuer,
        OidcProvider provider
    )
    {
        if (provider.Profile == OidcProviderProfile.Google)
        {
            issuer = OidcIssuers.Canonical(issuer);
        }
        string subject = Claim(principal, "sub") ?? throw Rejected();
        string? email = Claim(principal, "email");
        string? name = ProfileClaim(principal, "name");
        string? picture = ProfileClaim(principal, "picture");
        Uri? pictureUri = null;
        if (
            !Text(subject, 256)
            || !Text(issuer, 512)
            || email is not null && !Text(email, 320)
            || name is not null && !Text(name, 512)
            || picture is not null
                && (
                    !Text(picture, 2048)
                    || !Uri.TryCreate(picture, UriKind.Absolute, out pictureUri)
                    || pictureUri.Scheme != Uri.UriSchemeHttps
                    || pictureUri.UserInfo.Length != 0
                )
        )
        {
            throw Rejected();
        }
        DateTimeOffset now = clock.GetUtcNow().ToUniversalTime();
        DateTimeOffset? authenticatedAt = null;
        if (Claim(principal, "auth_time") is { } time)
        {
            if (
                !long.TryParse(
                    time,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out long seconds
                )
                || seconds < 0
                || seconds > now.AddMinutes(1).ToUnixTimeSeconds()
            )
            {
                throw Rejected();
            }
            authenticatedAt = DateTimeOffset.FromUnixTimeSeconds(seconds);
        }
        return new OidcExternalIdentity(
            provider.Id,
            issuer,
            subject,
            email,
            bool.TryParse(Claim(principal, "email_verified"), out bool verified)
                && verified,
            now,
            authenticatedAt
        )
        {
            DisplayName = name,
            PictureUrl = pictureUri,
            EmailDomainOwnerVerified = BooleanClaim(principal, "xms_edov"),
            IsPrivateEmail = BooleanClaim(principal, "is_private_email"),
        };
    }

    private static void RequireOrigin(
        HttpContext http,
        OidcProvider provider
    ) => _ = PublicOrigin(http, provider);

    private static void ValidateContext(OidcLoginContext context)
    {
        if (
            !Enum.IsDefined(context.Purpose)
            || !Text(context.ContextId, 256)
            || !LocalPath(context)
            || context.Purpose != OidcLoginPurpose.Reauthenticate
                && context.Reauthentication is not null
        )
        {
            throw Rejected();
        }
    }

    private static string? ProfileClaim(ClaimsPrincipal principal, string name)
    {
        string? value = Claim(principal, name);
        if (
            value is not null
            && principal.FindFirst(name)!.ValueType != ClaimValueTypes.String
        )
        {
            throw Rejected();
        }
        return value;
    }

    private static bool? BooleanClaim(ClaimsPrincipal principal, string name) =>
        Claim(principal, name) switch
        {
            null => null,
            "true" => true,
            "false" => false,
            _ => throw Rejected(),
        };

    private static string? Claim(ClaimsPrincipal principal, string name)
    {
        Claim[] claims = [.. principal.FindAll(name)];
        return claims.Length switch
        {
            0 => null,
            1 => claims[0].Value,
            _ => throw Rejected(),
        };
    }

    private static CookieOptions Cookie(DateTimeOffset expires) =>
        new()
        {
            HttpOnly = true,
            Secure = true,
            SameSite = SameSiteMode.None,
            Path = "/",
            Expires = expires,
            IsEssential = true,
        };

    private static bool Text(string? value, int maximum) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= maximum
        && !value.Any(char.IsControl);

    // A provider reauthentication may return to a page with a query: the
    // step-up goes back to the page that asked for it.
    private static bool LocalPath(OidcLoginContext context) =>
        OidcReturnPaths.IsLocal(
            context.ReturnPath,
            context.Purpose == OidcLoginPurpose.Reauthenticate
        );

    private static string RandomSecret() =>
        Convert
            .ToBase64String(RandomNumberGenerator.GetBytes(32))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');

    private static bool Secret(string value) =>
        value.Length == 43
        && value.All(character =>
            char.IsAsciiLetterOrDigit(character) || character is '-' or '_'
        );

    private static string Hash(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    private static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");
}
