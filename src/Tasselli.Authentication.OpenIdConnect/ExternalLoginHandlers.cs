using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OAuth;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public sealed partial class ExternalLoginBridge
{
    private async Task<IAuthenticationHandler> HandlerAsync(
        HttpContext http,
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderBinding binding,
        ExternalLoginRun run
    )
    {
        // Null for a sign-in.
        var test = run as ExternalLoginTestRun;
        IAuthenticationHandler handler;
        IDataProtectionProvider protection =
            http.RequestServices.GetRequiredService<IDataProtectionProvider>();
        string callbackPath = ExternalLoginRules.Callback(definition);
        string callback = new Uri(
            RequireOrigin(http),
            _host.Public.PublicPathBase + callbackPath
        ).AbsoluteUri;
        async Task<string> SecretAsync()
        {
            (
                ExternalProviderDefinition _,
                ExternalProviderDriver _,
                ExternalProviderBinding? current
            ) = await ResolveAsync(http, binding.Key, run);
            if (current != binding)
            {
                throw ExternalLoginRules.Rejected();
            }

            run.Step = ExternalLoginTestFailure.Credentials;
            string secret = await _secrets.GetAsync(
                binding,
                http.RequestAborted
            );
            if (!ExternalLoginRules.Text(secret, 16_384))
            {
                throw ExternalLoginRules.Rejected();
            }

            run.Step = ExternalLoginTestFailure.Exchange;
            return secret;
        }
        if (driver.Protocol == ExternalLoginProtocol.OpenIdConnect)
        {
            ConfigurationManager<OpenIdConnectConfiguration> configuration =
                test is null
                    ? _host.Configuration(
                        definition,
                        driver,
                        _transport,
                        binding
                    )
                    : ExternalLoginHost.Discovery(
                        definition,
                        driver,
                        _transport,
                        test
                    );
            var options = new OpenIdConnectOptions
            {
                ClientId = definition.ClientId,
                CallbackPath = callbackPath,
                SignInScheme = "tasselli.external.no-session",
                SignOutScheme = "tasselli.external.no-session",
                RemoteSignOutPath = "",
                SignedOutCallbackPath = "",
                ResponseType = OpenIdConnectResponseType.Code,
                ResponseMode = definition.UseFormPost
                    ? OpenIdConnectResponseMode.FormPost
                    : OpenIdConnectResponseMode.Query,
                UsePkce = definition.UsePkce,
                PushedAuthorizationBehavior =
                    PushedAuthorizationBehavior.Disable,
                SaveTokens = false,
                GetClaimsFromUserInfoEndpoint = false,
                MapInboundClaims = false,
                DisableTelemetry = true,
                UseTokenLifetime = false,
                RemoteAuthenticationTimeout = ExternalLoginRules.Lifetime,
                TimeProvider = _clock,
                StateDataFormat = _host.State,
                Backchannel = _transport.Client(
                    driver,
                    ExternalDestination.Token
                ),
                ConfigurationManager = configuration,
                TokenValidationParameters = new TokenValidationParameters
                {
                    RequireSignedTokens = true,
                    RequireExpirationTime = true,
                    ValidateIssuer = true,
                    ValidIssuer = definition.Issuer.OriginalString,
                    ValidateAudience = true,
                    ValidAudience = definition.ClientId,
                    ValidateLifetime = true,
                    ClockSkew = TimeSpan.FromSeconds(30),
                    ValidAlgorithms = definition.ValidAlgorithms,
                    NameClaimType = "sub",
                },
            };
            ConfigureCookies(options);
            options.ProtocolValidator.NonceLifetime =
                ExternalLoginRules.Lifetime;
            options.Scope.Clear();
            foreach (string scope in definition.Scopes)
            {
                options.Scope.Add(scope);
            }

            options.Events = new OpenIdConnectEvents
            {
                OnMessageReceived = context =>
                {
                    if (
                        context.ProtocolMessage.IdToken is not null
                        || context.ProtocolMessage.AccessToken is not null
                    )
                    {
                        throw ExternalLoginRules.Rejected();
                    }
                    return Task.CompletedTask;
                },
                OnRedirectToIdentityProvider = context =>
                {
                    context.ProtocolMessage.RedirectUri = callback;
                    if (OidcLoginBridge.IsReauthentication(context.Properties))
                    {
                        context.ProtocolMessage.Prompt = "login";
                        context.ProtocolMessage.MaxAge = "0";
                        context.ProtocolMessage.SetParameter(
                            "claims",
                            "{\"id_token\":{\"auth_time\":{\"essential\":true}}}"
                        );
                    }
                    else if (
                        OidcLoginBridge.IsAccountChoice(context.Properties)
                    )
                    {
                        context.ProtocolMessage.Prompt =
                            OidcLoginBridge.AccountChoicePrompt;
                    }
                    return Task.CompletedTask;
                },
                OnAuthorizationCodeReceived = async context =>
                {
                    // CallbackAsync compared the iss it found. A provider whose
                    // metadata promises one sends no response without it.
                    OpenIdConnectConfiguration metadata =
                        await configuration.GetConfigurationAsync(
                            http.RequestAborted
                        );
                    if (
                        metadata.AuthorizationResponseIssParameterSupported
                        && context.ProtocolMessage.Iss is null
                    )
                    {
                        run.Step = ExternalLoginTestFailure.Issuer;
                        throw ExternalLoginRules.Rejected();
                    }

                    context.TokenEndpointRequest!.ClientSecret =
                        await SecretAsync();
                    context.TokenEndpointRequest.RedirectUri = callback;
                },
                OnTokenResponseReceived = context =>
                {
                    if (test is null)
                    {
                        run.Step = ExternalLoginTestFailure.IdToken;
                        return Task.CompletedTask;
                    }

                    // The handler reads an error sent with status 200 as a
                    // response without an ID token.
                    if (context.TokenEndpointResponse.Error is { Length: > 0 })
                    {
                        InvalidOperationException error =
                            ExternalLoginRules.Rejected();
                        error.Data["error"] = context
                            .TokenEndpointResponse
                            .Error;
                        throw error;
                    }

                    if (
                        string.IsNullOrEmpty(
                            context.TokenEndpointResponse.AccessToken
                        )
                    )
                    {
                        throw ExternalLoginRules.Rejected();
                    }

                    test.Step = ExternalLoginTestFailure.IdToken;
                    return Task.CompletedTask;
                },
                OnTokenValidated = context =>
                {
                    OidcTokenRules.ValidateCodeFlow(
                        context.SecurityToken,
                        definition.ValidAlgorithms,
                        definition.ClientId
                    );
                    run.Step = ExternalLoginTestFailure.Profile;
                    ExternalLoginIdentity identity = ReadIdentity(
                        context.Principal
                            ?? throw ExternalLoginRules.Rejected(),
                        context.SecurityToken.Issuer
                    );
                    ValidateIdentity(identity, definition, driver);
                    if (
                        identity.ProviderAuthenticatedAt
                        > _clock.GetUtcNow().AddSeconds(30)
                    )
                    {
                        throw ExternalLoginRules.Rejected();
                    }

                    if (test is not null)
                    {
                        test.Identity = identity;
                        test.Methods = ReadMethods(context.Principal);
                        // The handler checks the nonce after this event.
                        test.Step = ExternalLoginTestFailure.IdToken;
                        return Task.CompletedTask;
                    }

                    run.Step = ExternalLoginTestFailure.IdToken;

                    context.HttpContext.Items[IdentityKey] = identity;
                    ProviderTokenCapture.FromOpenIdConnect(
                        context,
                        driver.TokenRetention,
                        definition.ClientId,
                        definition.Scopes
                    );
                    return Task.CompletedTask;
                },
                OnTicketReceived = context =>
                    test is null
                        ? CompleteAsync(
                            context,
                            definition,
                            driver,
                            binding,
                            run
                        )
                        : CompleteTestAsync(context, test, binding),
                OnRemoteFailure = context =>
                {
                    ProviderTokenItem.Drop(context.HttpContext);
                    context.HandleResponse();
                    return test is null
                        ? FailSignInAsync(
                            context.HttpContext,
                            binding.Key,
                            run,
                            context.Failure,
                            OidcLoginBridge.IsReauthentication(
                                context.Properties
                            )
                        )
                        : FailTestAsync(
                            context.HttpContext,
                            test,
                            context.Failure
                        );
                },
            };
            new OpenIdConnectPostConfigureOptions(protection).PostConfigure(
                Scheme,
                options
            );
            options.Validate(Scheme);
            handler = new OpenIdConnectHandler(
                new SnapshotOptions<OpenIdConnectOptions>(options),
                NullLoggerFactory.Instance,
                HtmlEncoder.Default,
                UrlEncoder.Default
            );
        }
        else
        {
            var options = new OAuthOptions
            {
                ClientId = definition.ClientId,
                ClientSecret = "resolved-at-code-exchange",
                CallbackPath = callbackPath,
                SignInScheme = "tasselli.external.no-session",
                AuthorizationEndpoint = definition
                    .AuthorizationEndpoint!
                    .AbsoluteUri,
                TokenEndpoint = definition.TokenEndpoint!.AbsoluteUri,
                UserInformationEndpoint = definition
                    .UserInfoEndpoint!
                    .AbsoluteUri,
                UsePkce = definition.UsePkce,
                SaveTokens = false,
                TimeProvider = _clock,
                RemoteAuthenticationTimeout = ExternalLoginRules.Lifetime,
                StateDataFormat = _host.State,
                Backchannel = _transport.Client(
                    driver,
                    ExternalDestination.Token
                ),
            };
            ConfigureCookies(options);
            foreach (string scope in definition.Scopes)
            {
                options.Scope.Add(scope);
            }

            options.Events = new OAuthEvents
            {
                OnCreatingTicket = async context =>
                {
                    if (!ExternalLoginRules.Text(context.AccessToken, 16_384))
                    {
                        throw ExternalLoginRules.Rejected();
                    }

                    run.Step = ExternalLoginTestFailure.Profile;
                    IExternalOAuthIdentityReader reader =
                        http.RequestServices.GetRequiredKeyedService<IExternalOAuthIdentityReader>(
                            driver.Id
                        );
                    ExternalLoginIdentity identity = await reader.ReadAsync(
                        new(
                            definition,
                            _transport.Client(
                                driver,
                                ExternalDestination.UserInfo
                            ),
                            context.AccessToken!
                        ),
                        http.RequestAborted
                    );
                    ValidateIdentity(identity, definition, driver);
                    if (test is not null)
                    {
                        test.Identity = identity;
                        return;
                    }

                    http.Items[IdentityKey] = identity;
                    ProviderTokenCapture.FromOAuth(
                        context,
                        driver.TokenRetention,
                        definition.ClientId,
                        definition.Scopes
                    );
                },
                OnTicketReceived = context =>
                    test is null
                        ? CompleteAsync(
                            context,
                            definition,
                            driver,
                            binding,
                            run
                        )
                        : CompleteTestAsync(context, test, binding),
                OnRemoteFailure = context =>
                {
                    ProviderTokenItem.Drop(context.HttpContext);
                    context.HandleResponse();
                    return test is null
                        ? FailSignInAsync(
                            context.HttpContext,
                            binding.Key,
                            run,
                            context.Failure
                        )
                        : FailTestAsync(
                            context.HttpContext,
                            test,
                            context.Failure
                        );
                },
            };
            new OAuthPostConfigureOptions<OAuthOptions, ExternalOAuthHandler>(
                protection
            ).PostConfigure(Scheme, options);
            options.Validate(Scheme);
            handler = new ExternalOAuthHandler(options, SecretAsync);
        }
        // The framework's verbose challenge/error logs can contain state/cookies or
        // provider response bodies. These request-local handlers use a silent logger.
        await handler.InitializeAsync(
            new AuthenticationScheme(Scheme, Scheme, handler.GetType()),
            http
        );
        return handler;
    }

    private static void ConfigureCookies(RemoteAuthenticationOptions options)
    {
        options.CorrelationCookie.Name =
            "__Host-tasselli.external.correlation.";
        options.CorrelationCookie.Path = "/";
        options.CorrelationCookie.SecurePolicy = CookieSecurePolicy.Always;
        options.CorrelationCookie.HttpOnly = true;
        options.CorrelationCookie.SameSite = SameSiteMode.None;
        if (options is OpenIdConnectOptions oidc)
        {
            oidc.NonceCookie.Name = "__Host-tasselli.external.nonce.";
            oidc.NonceCookie.Path = "/";
            oidc.NonceCookie.SecurePolicy = CookieSecurePolicy.Always;
            oidc.NonceCookie.HttpOnly = true;
            oidc.NonceCookie.SameSite = SameSiteMode.None;
        }
    }
}

internal sealed class SnapshotOptions<T>(T value) : IOptionsMonitor<T>
    where T : class
{
    public T CurrentValue => value;

    public T Get(string? name) => value;

    public IDisposable? OnChange(Action<T, string?> listener) => null;
}

internal sealed class ExternalOAuthHandler(
    OAuthOptions options,
    Func<Task<string>> secret
)
    : OAuthHandler<OAuthOptions>(
        new SnapshotOptions<OAuthOptions>(options),
        NullLoggerFactory.Instance,
        UrlEncoder.Default
    )
{
    protected override string BuildChallengeUrl(
        AuthenticationProperties properties,
        string redirectUri
    )
    {
        string url = base.BuildChallengeUrl(properties, redirectUri);
        if (!OidcLoginBridge.IsAccountChoice(properties))
        {
            return url;
        }

        // The configured endpoint may carry a prompt of its own: send one.
        var address = new Uri(url);
        Dictionary<string, StringValues> query = QueryHelpers.ParseQuery(
            address.Query
        );
        query["prompt"] = OidcLoginBridge.AccountChoicePrompt;
        return QueryHelpers.AddQueryString(
            address.GetLeftPart(UriPartial.Path),
            query
        );
    }

    protected override async Task<OAuthTokenResponse> ExchangeCodeAsync(
        OAuthCodeExchangeContext context
    )
    {
        Options.ClientSecret = await secret();
        return await base.ExchangeCodeAsync(context);
    }
}
