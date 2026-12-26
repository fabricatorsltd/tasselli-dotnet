using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Mailing;

public static class MailboxTokenRegistration
{
    /// <summary>
    /// Answers IMailAccessTokenSource for the Graph and Gmail connections with
    /// MailAuthentication.DelegatedOAuth from their stored consent. It needs
    /// AddTasselliMailboxProviders, an IMailboxGrantStore, an ISecretProtector
    /// and an IOidcClientSecretSource. Register the host's own
    /// IMailAccessTokenSource before this call: it keeps every other request.
    /// AddTasselliGraphConnectionTokens can come before or after.
    /// </summary>
    public static IServiceCollection AddTasselliMailboxTokens(
        this IServiceCollection services,
        Action<MailboxTokenOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        if (
            services.Any(service =>
                service.ServiceType == typeof(MailboxTokensEnabled)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliMailboxTokens is already registered."
            );
        }
        services.AddSingleton<MailboxTokensEnabled>();
        services
            .AddOptions<MailboxTokenOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "Invalid mailbox token configuration."
            )
            .ValidateOnStart();
        services
            .AddOptions<MailboxTokenStart>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IMailboxGrantRenewal))
                    && registered.IsService(typeof(IMailboxGrantStore))
                    && registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IOidcClientSecretSource)),
                "AddTasselliMailboxTokens needs AddTasselliMailboxProviders, an IMailboxGrantStore, an ISecretProtector and an IOidcClientSecretSource."
            )
            .Validate<IServiceScopeFactory>(
                (_, scopes) =>
                    TokenSourceChain.Reaches<MailboxTokenSource>(scopes),
                "Another IMailAccessTokenSource replaced the one of AddTasselliMailboxTokens. Register the host's own source before it."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<MailboxTokenCache>();
        TokenSourceChain.KeepBehind(services, MailboxTokenSource.HostSource);
        services.AddScoped<IMailAccessTokenSource, MailboxTokenSource>();
        return services;
    }
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class MailboxTokenStart;
