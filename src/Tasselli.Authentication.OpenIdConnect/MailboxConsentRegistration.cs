using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Authentication.OpenIdConnect;

public static class MailboxConsentRegistration
{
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
        services.AddConsentFlow(MailboxConsentFeature.Instance, mailboxes);
        services.AddScoped<IMailboxConsentCompletion, TCompletion>();
        services.AddScoped(provider => new MailboxConsentFlow(provider));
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
