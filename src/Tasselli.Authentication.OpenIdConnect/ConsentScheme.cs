using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The handler of ASP.NET for the redirect, PKCE, the state and its cookie. It
// logs nothing: its messages carry the query of the callback and the text of a
// provider's error, which can hold a code or an address.
internal sealed class ConsentHandler(
    IOptionsMonitor<OpenIdConnectOptions> options,
    HtmlEncoder html,
    UrlEncoder url
) : OpenIdConnectHandler(options, NullLoggerFactory.Instance, html, url)
{
    private static readonly object StateKey = new();

    // What the flow of this browser wrote, for the feature of the scheme to
    // read: null until the cookie of the state was found, also when the state
    // itself was genuine.
    internal static AuthenticationProperties? Bound(HttpContext http) =>
        http.Items[StateKey] as AuthenticationProperties;

    protected override bool ValidateCorrelationId(
        AuthenticationProperties properties
    )
    {
        if (!base.ValidateCorrelationId(properties))
        {
            return false;
        }
        Context.Items[StateKey] = properties;
        return true;
    }
}

// The scheme of one provider of a feature: what it reads and writes has the
// names of the feature.
internal sealed class ConsentScheme<TState, TGrant>(
    ConsentFeature<TState, TGrant> feature,
    OidcProvider provider
)
    where TState : ConsentState
    where TGrant : class, IConsentGrant
{
    private readonly ConsentNames _names = feature.Names;

    // The rules of a sign-in, for the tokens too, except what redeems the
    // code: the callback stops before it.
    internal void Configure(OpenIdConnectOptions options)
    {
        OidcRegistration.Configure(options, provider);
        options.SignInScheme = _names.BlockedScheme;
        options.SignOutScheme = _names.BlockedScheme;
        options.RemoteAuthenticationTimeout = ConsentRules.Lifetime;
        options.CorrelationCookie.Name = _names.StateCookie;
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
        // The nonce is in the state, so the handler writes no cookie for it.
        options.ProtocolValidator.RequireNonce = false;
        options.Scope.Clear();
        options.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = context =>
            {
                Redirect(context);
                return Task.CompletedTask;
            },
            OnMessageReceived = context =>
            {
                Receive(context);
                return Task.CompletedTask;
            },
            OnAuthorizationCodeReceived = context =>
            {
                Keep(context);
                return Task.CompletedTask;
            },
            OnAccessDenied = context =>
            {
                context.HandleResponse();
                // Google leaves the issuer out when the person declines. The
                // state already names the flow, and a refusal grants nothing.
                string? issuer = context.HttpContext.Request.Query["iss"];
                return ReturnAsync(
                    context.HttpContext,
                    issuer is null || ConsentRules.IsIssuer(provider, issuer)
                        ? ConsentOutcomes.Denied
                        : ConsentOutcomes.Failed
                );
            },
            OnRemoteFailure = context =>
            {
                context.HandleResponse();
                return ReturnAsync(context.HttpContext, ConsentOutcomes.Failed);
            },
        };
    }

    private void Redirect(RedirectContext context)
    {
        TState state = ConsentRules.Read<TState>(_names, context.Properties)
            ?? throw ConsentRules.Rejected();
        OpenIdConnectMessage message = context.ProtocolMessage;
        message.RedirectUri = ConsentRules.Callback(state, provider);
        message.Nonce = state.Nonce;
        message.Scope = string.Join(' ', feature.Scopes(provider, state));
        // The person always chooses the account.
        message.Prompt = "select_account";
        // Microsoft does not accept a hint beside the account chooser.
        if (provider.Profile == OidcProviderProfile.Google)
        {
            message.LoginHint = context.Properties.GetParameter<string>(
                ConsentRules.LoginHint
            );
            // Google gives a refresh token only for offline access, and to a
            // person who agreed before only when asked to.
            message.Prompt = "select_account consent";
            message.SetParameter("access_type", "offline");
        }
    }

    private void Receive(MessageReceivedContext context)
    {
        OidcLoginBridge.ValidateCallback(context.HttpContext, provider);
        IQueryCollection query = context.HttpContext.Request.Query;
        if (
            query["code"].Count > 1
            || query["state"].Count > 1
            || query["iss"].Count > 1
            || query["error"].Count > 1
            || query.ContainsKey("code") && query.ContainsKey("error")
            || context.ProtocolMessage.Code?.Length > 4096
            || context.ProtocolMessage.State?.Length > 16_384
            || context.ProtocolMessage.IdToken is not null
            || context.ProtocolMessage.AccessToken is not null
        )
        {
            throw ConsentRules.Rejected();
        }
    }

    // The code is not used here: ASP.NET runs the callback before it sets the
    // user of the request, so the finish decides who may use it.
    private void Keep(AuthorizationCodeReceivedContext context)
    {
        HttpContext http = context.HttpContext;
        IServiceProvider services = http.RequestServices;
        DateTimeOffset now = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow();
        if (
            Bound(http) is not { } state
            || state.ProviderId != provider.Id
            || state.Origin
                != OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri
            || now - state.StartedAt >= ConsentRules.Lifetime
            || !ConsentRules.IsIssuer(provider, http.Request.Query["iss"])
            || context.ProtocolMessage.Code is not { Length: > 0 } code
            || context.TokenEndpointRequest?.GetParameter("code_verifier")
                is not { Length: > 0 } verifier
        )
        {
            throw ConsentRules.Rejected();
        }
        services
            .GetRequiredService<ConsentCookie<TState>>()
            .Write(http, new(state, code, verifier, now));
        context.HandleResponse();
        http.Response.Redirect(Location(state, ConsentOutcomes.Finish));
    }

    private Task ReturnAsync(HttpContext http, string outcome)
    {
        if (Bound(http) is not { } state)
        {
            // Not the browser that began: nothing of the flow is shown.
            feature.Metrics.Flow(provider.Id, ConsentOutcomes.Rejected);
            return OidcLoginBridge.FailAsync(http);
        }
        feature.Metrics.Flow(provider.Id, outcome);
        if (outcome == ConsentOutcomes.Failed)
        {
            new ConsentStep(feature, http.RequestServices, provider.Id).Failed(
                "callback",
                Rfc7009Client.ErrorCode(http.Request.Query["error"])
                    ?? "invalid"
            );
        }
        http.Response.Redirect(Location(state, outcome));
        return Task.CompletedTask;
    }

    // The return path has no query of its own.
    private string Location(TState state, string outcome) =>
        OidcReturnPaths.ToLocation(state.ReturnPath)
        + "?"
        + _names.Word
        + "="
        + outcome;

    private TState? Bound(HttpContext http) =>
        ConsentHandler.Bound(http) is { } properties
            ? ConsentRules.Read<TState>(_names, properties)
            : null;
}

// The rules that need no feature.
internal static class ConsentRules
{
    internal const string LoginHint = "login_hint";

    // The longest a person can stay at the provider. The handler only lets
    // its cookie expire, so the callback compares the time as well.
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private const string MicrosoftIssuer = "https://login.microsoftonline.com/";
    private const string MicrosoftVersion = "/v2.0";

    internal static void Write<TState>(
        ConsentNames names,
        AuthenticationProperties properties,
        TState state
    )
        where TState : ConsentState =>
        properties.Items[names.StateProperty] = JsonSerializer.Serialize(state);

    internal static TState? Read<TState>(
        ConsentNames names,
        AuthenticationProperties properties
    )
        where TState : ConsentState =>
        properties.Items.TryGetValue(names.StateProperty, out string? value)
        && value is not null
            ? JsonSerializer.Deserialize<TState>(value)
            : null;

    internal static string Callback(
        ConsentState state,
        OidcProvider provider
    ) =>
        new Uri(
            new Uri(state.Origin),
            provider.PublicPathBase + provider.CallbackPath
        ).AbsoluteUri;

    internal static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");

    internal static string? Claim(ClaimsPrincipal principal, string type)
    {
        Claim[] claims = [.. principal.FindAll(type)];
        return claims.Length switch
        {
            0 => null,
            1 => claims[0].Value,
            _ => throw Rejected(),
        };
    }

    // RFC 9207. Google names the issuer in every answer with a code; Microsoft
    // does not, and one it sends has to be right all the same.
    internal static bool IsIssuer(OidcProvider provider, string? issuer) =>
        provider.Profile == OidcProviderProfile.Google
            ? issuer == OidcIssuers.Google
            : issuer is null
                || issuer == provider.Authority
                || provider.MicrosoftTenantId == "organizations"
                    && issuer.StartsWith(
                        MicrosoftIssuer,
                        StringComparison.Ordinal
                    )
                    && issuer.EndsWith(
                        MicrosoftVersion,
                        StringComparison.Ordinal
                    )
                    && issuer.Length
                        > MicrosoftIssuer.Length + MicrosoftVersion.Length
                    && MailboxTokenEndpoint.IsDirectory(
                        issuer[MicrosoftIssuer.Length..^MicrosoftVersion.Length]
                    );
}
