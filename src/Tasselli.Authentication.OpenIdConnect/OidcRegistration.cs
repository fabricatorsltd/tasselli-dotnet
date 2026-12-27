using System.Collections.Immutable;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public static class OidcRegistration
{
    private const string BlockedScheme = "tasselli.oidc.no-session";

    public static AuthenticationBuilder AddTasselliOidc(
        this IServiceCollection services,
        params OidcProvider[] providers
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(providers);
        if (
            providers.Length is < 1 or > 32
            || providers.Any(provider => provider is null)
            || providers.Select(provider => provider.Id).Distinct().Count()
                != providers.Length
        )
        {
            throw new ArgumentException("Configure distinct OIDC providers.");
        }
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<OidcBackchannel>();
        services.TryAddTransient<OidcCallbackHandler>();
        services.TryAddScoped<OidcLoginBridge>();
        services.TryAddScoped<OidcNativeTokenValidator>();
        ProviderTokenRegistration.AddSubject(services);
        ProviderTokenRegistration.AddRevocation(services);
        services.AddSingleton(new FixedRevocationProviders([.. providers]));
        ProviderTokenRegistration.RequireDistinctIds(services);
        AuthenticationBuilder authentication = services
            .AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, NoSessionHandler>(
                BlockedScheme,
                _ => { }
            );
        foreach (OidcProvider provider in providers)
        {
            provider.Validate();
            authentication.AddOpenIdConnect(provider.Scheme, options =>
                Configure(options, provider)
            );
            services.Configure<AuthenticationOptions>(options =>
                options.SchemeMap[provider.Scheme].HandlerType =
                    typeof(OidcCallbackHandler)
            );
            services
                .AddOptions<OpenIdConnectOptions>(provider.Scheme)
                .Configure<OidcBackchannel>(
                    (options, channel) => options.Backchannel = channel.Client
                );
        }
        if (
            providers.Any(provider =>
                provider.TokenRetention != ProviderTokenRetention.None
            )
        )
        {
            ProviderTokenRegistration.RequireSink(services);
        }
        // Read only by the Tasselli authentication state.
        services.TryAddSingleton<IReauthenticationProviderCatalog>(
            new ReauthenticationProviderCatalog(
                [
                    .. providers
                        .Where(provider => provider.SupportsReauthentication)
                        .Select(provider => provider.Id),
                ],
                RecentSessions(providers)
                    .ToImmutableDictionary(
                        provider => provider.Id,
                        provider =>
                            provider.ReauthenticationMaximumSessionAge!.Value,
                        StringComparer.Ordinal
                    )
            )
        );
        if (RecentSessions(providers).Any())
        {
            services.AddSingleton<IHostedService>(
                serviceProvider => new RecentSessionWarning(
                    [.. RecentSessions(providers)],
                    serviceProvider.GetRequiredService<ILoggerFactory>()
                )
            );
        }
        return authentication;
    }

    internal static void Configure(
        OpenIdConnectOptions options,
        OidcProvider provider
    )
    {
        options.Authority = provider.Authority;
        options.ClientId = provider.ClientId;
        options.CallbackPath = provider.CallbackPath;
        options.CorrelationCookie.Path = "/";
        options.NonceCookie.Path = "/";
        options.SignInScheme = BlockedScheme;
        options.SignOutScheme = BlockedScheme;
        options.RemoteSignOutPath = "";
        options.SignedOutCallbackPath = "";
        options.RequireHttpsMetadata = true;
        options.ResponseType = OpenIdConnectResponseType.Code;
        options.ResponseMode =
            provider.Profile == OidcProviderProfile.Apple
                ? OpenIdConnectResponseMode.FormPost
                : OpenIdConnectResponseMode.Query;
        options.UsePkce = provider.Profile != OidcProviderProfile.Apple;
        options.PushedAuthorizationBehavior =
            PushedAuthorizationBehavior.Disable;
        options.SaveTokens = false;
        options.GetClaimsFromUserInfoEndpoint = false;
        options.MapInboundClaims = false;
        options.UseTokenLifetime = false;
        options.DisableTelemetry = true;
        options.RemoteAuthenticationTimeout = TimeSpan.FromMinutes(5);
        options.ProtocolValidator.NonceLifetime = TimeSpan.FromMinutes(5);
        options.Scope.Clear();
        foreach (string scope in provider.Scopes)
        {
            options.Scope.Add(scope);
        }
        options.TokenValidationParameters = new TokenValidationParameters
        {
            RequireSignedTokens = true,
            RequireExpirationTime = true,
            ValidateIssuer = true,
            ValidIssuer = provider.Authority,
            ValidateAudience = true,
            ValidAudience = provider.ClientId,
            ValidateLifetime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            NameClaimType = "sub",
        };
        if (provider.Profile == OidcProviderProfile.Google)
        {
            // Google documents both issuer spellings; ReadIdentity keeps the
            // https one.
            options.TokenValidationParameters.ValidIssuers =
            [
                OidcIssuers.Google,
                OidcIssuers.GoogleBare,
            ];
        }
        MicrosoftOidcValidation.Configure(
            options.TokenValidationParameters,
            provider
        );
        options.Events = new OpenIdConnectEvents
        {
            OnMessageReceived = context =>
            {
                OidcLoginBridge.ValidateCallback(context.HttpContext, provider);
                if (
                    context.ProtocolMessage.Code?.Length > 4096
                    || context.ProtocolMessage.State?.Length > 16_384
                    || context.ProtocolMessage.IdToken is not null
                    || context.ProtocolMessage.AccessToken is not null
                )
                {
                    throw new InvalidOperationException(
                        "Authentication.ExternalRejected"
                    );
                }
                return Task.CompletedTask;
            },
            OnRedirectToIdentityProvider = context =>
            {
                context.ProtocolMessage.RedirectUri = new Uri(
                    OidcLoginBridge.PublicOrigin(context.HttpContext, provider),
                    provider.PublicPathBase + provider.CallbackPath
                ).AbsoluteUri;
                if (OidcLoginBridge.IsReauthentication(context.Properties))
                {
                    // A recent session needs no fresh login: a provider
                    // that cannot force one gets only the auth_time request.
                    bool fresh =
                        provider.ReauthenticationFreshness
                        == OidcReauthenticationFreshness.FreshLogin;
                    context.ProtocolMessage.Prompt = fresh ? "login" : null;
                    context.ProtocolMessage.MaxAge = fresh ? "0" : null;
                    context.ProtocolMessage.SetParameter(
                        "claims",
                        "{\"id_token\":{\"auth_time\":{\"essential\":true}}}"
                    );
                    return Task.CompletedTask;
                }
                bool choose = OidcLoginBridge.IsAccountChoice(
                    context.Properties
                );
                if (choose)
                {
                    context.ProtocolMessage.Prompt =
                        OidcLoginBridge.AccountChoicePrompt;
                }
                if (
                    provider.Profile == OidcProviderProfile.Google
                    && provider.TokenRetention != ProviderTokenRetention.None
                )
                {
                    // Google issues a refresh token only for offline access,
                    // and again after consent only when asked to.
                    context.ProtocolMessage.SetParameter(
                        "access_type",
                        "offline"
                    );
                    if (provider.ForceRefreshToken)
                    {
                        context.ProtocolMessage.Prompt = choose
                            ? OidcLoginBridge.AccountChoicePrompt + " consent"
                            : "consent";
                    }
                }
                return Task.CompletedTask;
            },
            OnAuthorizationCodeReceived = async context =>
            {
                OidcLoginBridge.ValidateFlowOrigin(
                    context.HttpContext,
                    provider,
                    context.Properties
                );
                string secret = await context
                    .HttpContext.RequestServices.GetRequiredService<IOidcClientSecretSource>()
                    .GetAsync(provider.Id, context.HttpContext.RequestAborted);
                if (
                    string.IsNullOrWhiteSpace(secret)
                    || secret.Length > 16_384
                    || secret.Any(char.IsControl)
                )
                {
                    throw new InvalidOperationException(
                        "Invalid OIDC client credential."
                    );
                }
                context.TokenEndpointRequest!.ClientSecret = secret;
                context.TokenEndpointRequest.RedirectUri = new Uri(
                    OidcLoginBridge.PublicOrigin(context.HttpContext, provider),
                    provider.PublicPathBase + provider.CallbackPath
                ).AbsoluteUri;
            },
            OnTokenValidated = context =>
            {
                OidcTokenRules.ValidateCodeFlow(
                    context.SecurityToken,
                    context.Options.TokenValidationParameters.ValidAlgorithms
                        ?? [],
                    provider.ClientId
                );
                Bridge(context.HttpContext.RequestServices)
                    .ReadIdentity(context, provider);
                ProviderTokenCapture.FromOpenIdConnect(
                    context,
                    provider.TokenRetention,
                    provider.ClientId,
                    provider.Scopes
                );
                return Task.CompletedTask;
            },
            OnTicketReceived = async context =>
            {
                try
                {
                    await Bridge(context.HttpContext.RequestServices)
                        .CompleteAsync(context, provider);
                }
                catch (Exception error)
                    when ((
                            error is not OperationCanceledException
                            || !context
                                .HttpContext
                                .RequestAborted
                                .IsCancellationRequested
                        ) && !context.Response.HasStarted
                    )
                {
                    context.HandleResponse();
                    await OidcLoginBridge.FailAsync(
                        context.HttpContext,
                        OidcLoginBridge.IsReauthentication(context.Properties)
                    );
                }
            },
            OnRemoteFailure = context =>
            {
                ProviderTokenItem.Drop(context.HttpContext);
                context.HandleResponse();
                return OidcLoginBridge.FailAsync(
                    context.HttpContext,
                    OidcLoginBridge.IsReauthentication(context.Properties)
                );
            },
        };
    }

    private static IEnumerable<OidcProvider> RecentSessions(
        OidcProvider[] providers
    ) =>
        providers.Where(provider =>
            provider.SupportsReauthentication
            && provider.ReauthenticationFreshness
                == OidcReauthenticationFreshness.RecentSession
        );

    private static OidcLoginBridge Bridge(IServiceProvider services) =>
        services.GetRequiredService<OidcLoginBridge>();
}

internal sealed class OidcBackchannel : IDisposable
{
    public HttpClient Client { get; } =
        new(
            new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                MaxResponseHeadersLength = 32,
            }
        )
        {
            Timeout = TimeSpan.FromSeconds(15),
            MaxResponseContentBufferSize = 1_048_576,
        };

    public void Dispose() => Client.Dispose();
}

internal sealed class NoSessionHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder
)
    : AuthenticationHandler<AuthenticationSchemeOptions>(
        options,
        logger,
        encoder
    ),
        IAuthenticationSignInHandler
{
    public Task SignInAsync(
        System.Security.Claims.ClaimsPrincipal user,
        AuthenticationProperties? properties
    ) =>
        throw new InvalidOperationException(
            "Product login completion required."
        );

    public Task SignOutAsync(AuthenticationProperties? properties) =>
        throw new InvalidOperationException(
            "Product session revocation required."
        );

    protected override Task<AuthenticateResult> HandleAuthenticateAsync() =>
        Task.FromResult(AuthenticateResult.NoResult());
}

internal sealed class ReauthenticationProviderCatalog(
    ImmutableArray<string> providerIds,
    ImmutableDictionary<string, TimeSpan> recentSessionMaximumAges
) : IReauthenticationProviderCatalog
{
    public ImmutableArray<string> ProviderIds { get; } = providerIds;

    public ImmutableDictionary<
        string,
        TimeSpan
    > RecentSessionMaximumAges { get; } = recentSessionMaximumAges;
}

// Once at start for each provider that accepts a recent provider session.
internal sealed partial class RecentSessionWarning(
    ImmutableArray<OidcProvider> providers,
    ILoggerFactory loggers
) : IHostedService
{
    public Task StartAsync(CancellationToken cancellationToken)
    {
        ILogger logger = loggers.CreateLogger<OidcLoginBridge>();
        foreach (OidcProvider provider in providers)
        {
            LogRecentSession(
                logger,
                provider.Id,
                provider.ReauthenticationMaximumSessionAge!.Value
            );
        }
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    [LoggerMessage(
        Level = LogLevel.Warning,
        Message = "Provider reauthentication with {ProviderId} uses RecentSession: it accepts a provider session authenticated within {MaximumSessionAge} instead of a fresh login. This is a weaker guarantee than a fresh provider login or a password, passkey or TOTP step-up."
    )]
    private static partial void LogRecentSession(
        ILogger logger,
        string providerId,
        TimeSpan maximumSessionAge
    );
}
