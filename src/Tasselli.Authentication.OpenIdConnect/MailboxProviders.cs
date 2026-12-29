using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// The providers AddTasselliMailboxProviders registered.
internal sealed record MailboxProviders(ImmutableArray<OidcProvider> Providers)
    : ConsentProviders(Providers);

public static class MailboxProviderRegistration
{
    /// <summary>
    /// Adds the providers where people connect their own mailbox, Microsoft
    /// 365 or Gmail. Call it once, in every process that sends mail or lets
    /// people connect. Each provider needs a client that no sign-in provider
    /// uses, and keeps the default scopes. For Microsoft name one directory or
    /// "organizations"; personal accounts are not supported. IOidcClientSecretSource
    /// supplies the client secrets, and IProviderTokenRevocation knows these
    /// providers too. It adds no way to sign in.
    /// </summary>
    public static IServiceCollection AddTasselliMailboxProviders(
        this IServiceCollection services,
        params OidcProvider[] providers
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(providers);
        if (
            services.Any(service =>
                service.ServiceType == typeof(MailboxProviders)
            )
        )
        {
            throw new InvalidOperationException(
                "AddTasselliMailboxProviders is already registered."
            );
        }
        ConsentProviderRegistration.Validate(MailboxGrantSeal.Names, providers);
        var mailboxes = new MailboxProviders([.. providers]);
        services.AddConsentProviders(
            MailboxGrantSeal.Names,
            mailboxes,
            "A mailbox provider has the id or the client id of a sign-in provider. Register a client of its own for mailboxes."
        );
        services.AddScoped<IMailboxGrantRenewal>(
            provider => new MailboxGrantRenewal(
                mailboxes,
                provider.GetRequiredService<MailboxTokenEndpoint>(),
                provider.GetRequiredService<IMailboxGrantStore>(),
                provider.GetRequiredService<ISecretProtector>(),
                provider
            )
        );
        services.AddScoped(provider => new MailboxGrants(
            provider.GetRequiredService<IMailboxGrantRenewal>(),
            provider.GetRequiredService<IMailboxGrantStore>(),
            provider.GetRequiredService<ISecretProtector>(),
            provider.GetRequiredService<IProviderTokenRevocation>()
        ));
        return services;
    }
}

// What a consent asks for. The whole set each time: a later flow replaces it.
internal static class MailboxScopes
{
    private const string Shared = ".Shared";

    internal static ImmutableArray<string> For(
        OidcProviderProfile profile,
        MailCapability capabilities,
        bool largeMessages,
        bool sharedMailbox = false
    )
    {
        if (!MailboxCapabilities.AreSupported(capabilities))
        {
            throw new ArgumentException(
                "A consent covers MailCapability.Send, Read or both; ListFolders goes with Read or alone.",
                nameof(capabilities)
            );
        }
        return profile switch
        {
            OidcProviderProfile.Microsoft => Microsoft(
                capabilities,
                largeMessages,
                sharedMailbox ? Shared : ""
            ),
            OidcProviderProfile.Google when sharedMailbox =>
                throw new ArgumentException(
                    "Only Microsoft has shared mailboxes.",
                    nameof(sharedMailbox)
                ),
            OidcProviderProfile.Google
                when capabilities != MailCapability.Send =>
                throw new ArgumentException(
                    "A Google mailbox can only send: nothing reads Gmail with a consent.",
                    nameof(capabilities)
                ),
            OidcProviderProfile.Google =>
            [
                "openid",
                "email",
                "https://www.googleapis.com/auth/gmail.send",
            ],
            _ => throw new ArgumentException(
                "Not a provider of mailboxes.",
                nameof(profile)
            ),
        };
    }

    private static ImmutableArray<string> Microsoft(
        MailCapability capabilities,
        bool largeMessages,
        string suffix
    )
    {
        List<string> scopes =
        [
            "openid",
            "profile",
            "offline_access",
            "User.Read",
        ];
        if (capabilities.HasFlag(MailCapability.Send))
        {
            scopes.Add("Mail.Send" + suffix);
            if (largeMessages)
            {
                scopes.Add("Mail.ReadWrite" + suffix);
            }
        }
        if (MailboxCapabilities.NeedReading(capabilities))
        {
            scopes.Add("Mail.Read" + suffix);
        }
        return [.. scopes];
    }
}
