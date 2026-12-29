using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal static class ConsentFlowRegistration
{
    // The cookie of the finish and the callback of each provider of one
    // feature. The feature adds its public flow, its completion and its start
    // check, and calls this once.
    internal static void AddConsentFlow<TState, TGrant>(
        this IServiceCollection services,
        ConsentFeature<TState, TGrant> feature,
        ConsentProviders providers
    )
        where TState : ConsentState
        where TGrant : class, IConsentGrant
    {
        services.AddDataProtection();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<OidcBackchannel>();
        services.TryAddScoped<OidcNativeTokenValidator>();
        services.AddSingleton(provider => new ConsentCookie<TState>(
            feature.Names,
            provider.GetRequiredService<IDataProtectionProvider>(),
            provider.GetRequiredService<TimeProvider>()
        ));
        // What AddOpenIdConnect adds, for a handler of our own.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                IPostConfigureOptions<OpenIdConnectOptions>,
                OpenIdConnectPostConfigureOptions
            >()
        );
        AuthenticationBuilder authentication = services
            .AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, NoSessionHandler>(
                feature.Names.BlockedScheme,
                _ => { }
            );
        foreach (OidcProvider provider in providers.Providers)
        {
            authentication.AddRemoteScheme<
                OpenIdConnectOptions,
                ConsentHandler
            >(
                provider.Scheme,
                null,
                new ConsentScheme<TState, TGrant>(feature, provider).Configure
            );
            services
                .AddOptions<OpenIdConnectOptions>(provider.Scheme)
                .Configure<OidcBackchannel>(
                    (options, channel) => options.Backchannel = channel.Client
                );
        }
    }
}
