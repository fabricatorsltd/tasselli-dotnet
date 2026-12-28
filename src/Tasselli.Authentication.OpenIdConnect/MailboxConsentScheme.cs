using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

// One flow, as it travels in the state of the handler and then in the cookie
// of the finish. Both are encrypted; nothing of it is read from a query.
internal sealed record MailboxConsentState(
    Guid Id,
    string Secret,
    string ProviderId,
    string Origin,
    string ConnectionId,
    short? DatabaseIndex,
    long ConnectionRevision,
    MailCapability Capabilities,
    bool LargeMessages,
    string Authority,
    Guid UserId,
    string Session,
    string Nonce,
    string ReturnPath,
    DateTimeOffset StartedAt
)
{
    private const string Property = "tasselli.mailbox";

    // Null for the mailbox of the account.
    public string? SharedMailbox { get; init; }

    public override string ToString() => "[mailbox consent state]";

    internal AuthenticationSubject Subject() => new(Authority, UserId);

    internal void Write(AuthenticationProperties properties) =>
        properties.Items[Property] = JsonSerializer.Serialize(this);

    internal static MailboxConsentState? Read(
        AuthenticationProperties properties
    ) =>
        properties.Items.TryGetValue(Property, out string? value)
        && value is not null
            ? JsonSerializer.Deserialize<MailboxConsentState>(value)
            : null;
}

// The handler of ASP.NET for the redirect, PKCE, the state and its cookie. It
// logs nothing: its messages carry the query of the callback and the text of a
// provider's error, which can hold a code or an address.
internal sealed class MailboxConsentHandler(
    IOptionsMonitor<OpenIdConnectOptions> options,
    HtmlEncoder html,
    UrlEncoder url
) : OpenIdConnectHandler(options, NullLoggerFactory.Instance, html, url)
{
    private static readonly object StateKey = new();

    // The flow of this browser: null until the cookie of the state was found,
    // also when the state itself was genuine.
    internal static MailboxConsentState? Bound(HttpContext http) =>
        http.Items[StateKey] as MailboxConsentState;

    protected override bool ValidateCorrelationId(
        AuthenticationProperties properties
    )
    {
        if (!base.ValidateCorrelationId(properties))
        {
            return false;
        }
        Context.Items[StateKey] = MailboxConsentState.Read(properties);
        return true;
    }
}

internal static class MailboxConsentScheme
{
    internal const string LoginHint = "login_hint";

    // The longest a person can stay at the provider. The handler only lets
    // its cookie expire, so the callback compares the time as well.
    internal static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private const string MicrosoftIssuer = "https://login.microsoftonline.com/";
    private const string MicrosoftVersion = "/v2.0";

    // The rules of a sign-in, for the tokens too, except what redeems the
    // code: the callback stops before it.
    internal static void Configure(
        OpenIdConnectOptions options,
        OidcProvider provider
    )
    {
        OidcRegistration.Configure(options, provider);
        options.SignInScheme = MailboxConsentRegistration.BlockedScheme;
        options.SignOutScheme = MailboxConsentRegistration.BlockedScheme;
        options.RemoteAuthenticationTimeout = Lifetime;
        // No other site under the same domain can set this cookie.
        options.CorrelationCookie.Name = "__Host-tasselli.mailbox.";
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
        // The nonce is in the state, so the handler writes no cookie for it.
        options.ProtocolValidator.RequireNonce = false;
        options.Scope.Clear();
        options.Events = new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = context =>
            {
                Redirect(context, provider);
                return Task.CompletedTask;
            },
            OnMessageReceived = context =>
            {
                Receive(context, provider);
                return Task.CompletedTask;
            },
            OnAuthorizationCodeReceived = context =>
            {
                Keep(context, provider);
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
                    provider,
                    issuer is null || IsIssuer(provider, issuer)
                        ? MailboxConsentOutcomes.Denied
                        : MailboxConsentOutcomes.Failed
                );
            },
            OnRemoteFailure = context =>
            {
                context.HandleResponse();
                return ReturnAsync(
                    context.HttpContext,
                    provider,
                    MailboxConsentOutcomes.Failed
                );
            },
        };
    }

    internal static string Callback(
        MailboxConsentState state,
        OidcProvider provider
    ) =>
        new Uri(
            new Uri(state.Origin),
            provider.PublicPathBase + provider.CallbackPath
        ).AbsoluteUri;

    internal static InvalidOperationException Rejected() =>
        new("Authentication.ExternalRejected");

    private static void Redirect(RedirectContext context, OidcProvider provider)
    {
        MailboxConsentState state = MailboxConsentState.Read(context.Properties)
            ?? throw Rejected();
        OpenIdConnectMessage message = context.ProtocolMessage;
        message.RedirectUri = Callback(state, provider);
        message.Nonce = state.Nonce;
        message.Scope = string.Join(
            ' ',
            MailboxScopes.For(
                provider.Profile,
                state.Capabilities,
                state.LargeMessages,
                state.SharedMailbox is not null
            )
        );
        // The person always chooses the account.
        message.Prompt = "select_account";
        // Microsoft does not accept a hint beside the account chooser.
        if (provider.Profile == OidcProviderProfile.Google)
        {
            message.LoginHint = context.Properties.GetParameter<string>(
                LoginHint
            );
            // Google gives a refresh token only for offline access, and to a
            // person who agreed before only when asked to.
            message.Prompt = "select_account consent";
            message.SetParameter("access_type", "offline");
        }
    }

    private static void Receive(
        MessageReceivedContext context,
        OidcProvider provider
    )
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
            throw Rejected();
        }
    }

    // The code is not used here: ASP.NET runs the callback before it sets the
    // user of the request, so the finish decides who may use it.
    private static void Keep(
        AuthorizationCodeReceivedContext context,
        OidcProvider provider
    )
    {
        HttpContext http = context.HttpContext;
        IServiceProvider services = http.RequestServices;
        DateTimeOffset now = services
            .GetRequiredService<TimeProvider>()
            .GetUtcNow();
        if (
            MailboxConsentHandler.Bound(http) is not { } state
            || state.ProviderId != provider.Id
            || state.Origin
                != OidcLoginBridge.PublicOrigin(http, provider).AbsoluteUri
            || now - state.StartedAt >= Lifetime
            || !IsIssuer(provider, http.Request.Query["iss"])
            || context.ProtocolMessage.Code is not { Length: > 0 } code
            || context.TokenEndpointRequest?.GetParameter("code_verifier")
                is not { Length: > 0 } verifier
        )
        {
            throw Rejected();
        }
        services
            .GetRequiredService<MailboxConsentCookie>()
            .Write(http, new(state, code, verifier, now));
        context.HandleResponse();
        http.Response.Redirect(Location(state, MailboxConsentOutcomes.Finish));
    }

    private static Task ReturnAsync(
        HttpContext http,
        OidcProvider provider,
        string outcome
    )
    {
        if (MailboxConsentHandler.Bound(http) is not { } state)
        {
            // Not the browser that began: nothing of the flow is shown.
            MailboxConsentTelemetry.Count(
                provider.Id,
                MailboxConsentOutcomes.Rejected
            );
            return OidcLoginBridge.FailAsync(http);
        }
        MailboxConsentTelemetry.Count(provider.Id, outcome);
        if (outcome == MailboxConsentOutcomes.Failed)
        {
            MailboxConsentTelemetry.Failed(
                http.RequestServices,
                provider.Id,
                "callback",
                Rfc7009Client.ErrorCode(http.Request.Query["error"])
                    ?? "invalid"
            );
        }
        http.Response.Redirect(Location(state, outcome));
        return Task.CompletedTask;
    }

    // RFC 9207. Google names the issuer in every answer with a code; Microsoft
    // does not, and one it sends has to be right all the same.
    private static bool IsIssuer(OidcProvider provider, string? issuer) =>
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

    // The return path has no query of its own.
    private static string Location(MailboxConsentState state, string outcome) =>
        OidcReturnPaths.ToLocation(state.ReturnPath) + "?mailbox=" + outcome;
}
