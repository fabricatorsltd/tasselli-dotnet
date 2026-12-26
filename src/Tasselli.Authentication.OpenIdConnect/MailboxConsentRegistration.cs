using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

public static class MailboxConsentRegistration
{
    // Not the one of AddTasselliOidc, which can be there too: a scheme is
    // added once.
    internal const string BlockedScheme = "tasselli.mailbox.no-session";

    /// <summary>
    /// Adds MailboxConsentFlow, with which a signed-in person connects their
    /// own mailbox, and the callback /auth/oidc/callback/{id} of each provider
    /// of AddTasselliMailboxProviders, which has to come first. TCompletion
    /// saves the mailbox. It needs an IStrongAuthenticationAuthority, an
    /// IOneTimeIntentStore, an IMailboxGrantStore, an ISecretProtector and an
    /// IOidcClientSecretSource. The host maps the two routes that call the
    /// flow, and UseAuthentication serves the callback. Nobody signs in here.
    /// </summary>
    public static IServiceCollection AddTasselliMailboxConsent<TCompletion>(
        this IServiceCollection services
    )
        where TCompletion : class, IMailboxConsentCompletion
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services
                .FirstOrDefault(service =>
                    service.ServiceType == typeof(MailboxProviders)
                )
                ?.ImplementationInstance
            is not MailboxProviders mailboxes
        )
        {
            throw new InvalidOperationException(
                "Call AddTasselliMailboxProviders before AddTasselliMailboxConsent."
            );
        }
        if (
            services.Any(service =>
                service.ServiceType == typeof(MailboxConsentFlow)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliMailboxConsent is already registered."
            );
        }
        services.AddDataProtection();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<OidcBackchannel>();
        services.TryAddScoped<OidcNativeTokenValidator>();
        services.AddSingleton<MailboxConsentCookie>();
        services.AddScoped<IMailboxConsentCompletion, TCompletion>();
        services.AddScoped(provider => new MailboxConsentFlow(provider));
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
                BlockedScheme,
                _ => { }
            );
        foreach (OidcProvider provider in mailboxes.Providers)
        {
            authentication.AddRemoteScheme<
                OpenIdConnectOptions,
                MailboxConsentHandler
            >(provider.Scheme, null, options =>
                MailboxConsentScheme.Configure(options, provider)
            );
            services
                .AddOptions<OpenIdConnectOptions>(provider.Scheme)
                .Configure<OidcBackchannel>(
                    (options, channel) => options.Backchannel = channel.Client
                );
        }
        services
            .AddOptions<MailboxConsentStart>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IStrongAuthenticationAuthority))
                    && registered.IsService(typeof(IOneTimeIntentStore))
                    && registered.IsService(typeof(IMailboxGrantStore))
                    && registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IOidcClientSecretSource)),
                "AddTasselliMailboxConsent needs an IStrongAuthenticationAuthority, an IOneTimeIntentStore, an IMailboxGrantStore, an ISecretProtector and an IOidcClientSecretSource."
            )
            .ValidateOnStart();
        return services;
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class MailboxConsentStart;
