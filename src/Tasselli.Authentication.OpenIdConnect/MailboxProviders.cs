using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;

namespace Tasselli.Authentication.OpenIdConnect;

// The providers AddTasselliMailboxProviders registered.
internal sealed record MailboxProviders(ImmutableArray<OidcProvider> Providers)
{
    internal OidcProvider? Find(string id) =>
        Providers.FirstOrDefault(provider =>
            string.Equals(provider.Id, id, StringComparison.Ordinal)
        );

    // The client ids of Microsoft are GUIDs, which compare without case.
    internal static bool IsSameClient(
        OidcProviderProfile profile,
        string first,
        string second
    ) =>
        string.Equals(
            first,
            second,
            profile == OidcProviderProfile.Microsoft
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal
        );
}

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
        if (
            providers.Length is < 1 or > 32
            || providers.Any(provider => provider is null)
            || providers
                .Select(provider => provider.Id)
                .Distinct(StringComparer.Ordinal)
                .Count() != providers.Length
        )
        {
            throw new ArgumentException(
                "Configure distinct mailbox providers."
            );
        }
        foreach (OidcProvider provider in providers)
        {
            Validate(provider);
        }
        var mailboxes = new MailboxProviders([.. providers]);
        services.AddSingleton(mailboxes);
        ProviderTokenRegistration.AddRevocation(services);
        // The same array: the check at start tells it from those of sign-in.
        services.AddSingleton(
            new FixedRevocationProviders(mailboxes.Providers)
        );
        services
            .AddOptions<MailboxProviderStart>()
            .Validate<IServiceProvider>(
                (_, provider) => AreApartFromSignIn(mailboxes, provider),
                "A mailbox provider has the id or the client id of a sign-in provider. Register a client of its own for mailboxes."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton<MailboxTokenEndpoint>();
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

    private static void Validate(OidcProvider provider)
    {
        provider.Validate();
        if (
            provider.Profile
                is not (
                    OidcProviderProfile.Google
                    or OidcProviderProfile.Microsoft
                )
            || provider.MicrosoftTenantId
                is "common"
                    or "consumers"
                    or OidcProvider.MicrosoftConsumerTenant
        )
        {
            throw new ArgumentException(
                "A mailbox provider is Google, or Microsoft with one directory or \"organizations\"."
            );
        }
        if (
            !provider.Scopes.SequenceEqual(
                new OidcProvider(
                    provider.Id,
                    provider.Profile,
                    provider.ClientId,
                    provider.PublicOrigin
                ).Scopes,
                StringComparer.Ordinal
            )
            || provider.TokenRetention != ProviderTokenRetention.None
            || provider.AllowUnrevocableRetention
            || !provider.NativeClients.IsEmpty
            || provider.SupportsReauthentication
        )
        {
            throw new ArgumentException(
                "A mailbox provider cannot set scopes, token retention, native clients or reauthentication."
            );
        }
    }

    // Read at start, so the order of the registrations does not matter. The
    // client ids of runtime providers live in a store: only the ids of their
    // drivers can be compared.
    private static bool AreApartFromSignIn(
        MailboxProviders mailboxes,
        IServiceProvider services
    )
    {
        OidcProvider[] signIn =
        [
            .. services
                .GetServices<FixedRevocationProviders>()
                .Where(catalog => catalog.Providers != mailboxes.Providers)
                .SelectMany(catalog => catalog.Providers),
        ];
        IEnumerable<string> drivers = services
            .GetServices<ExternalRevocationDrivers>()
            .SelectMany(catalog => catalog.Drivers)
            .Select(driver => driver.Id);
        return !mailboxes.Providers.Any(mailbox =>
            signIn.Any(provider =>
                provider.Id == mailbox.Id
                || provider.Profile == mailbox.Profile
                    && ClientIds(provider)
                        .Any(client =>
                            MailboxProviders.IsSameClient(
                                mailbox.Profile,
                                client,
                                mailbox.ClientId
                            )
                        )
            ) || drivers.Contains(mailbox.Id, StringComparer.Ordinal)
        );
    }

    // Every client that people sign in with, those of the apps included.
    private static IEnumerable<string> ClientIds(OidcProvider provider) =>
        provider
            .NativeClients.SelectMany(client =>
                client
                    .ValidAudiences.Concat(client.ValidAuthorizedParties)
                    .Append(client.CodeRedemptionClientId)
            )
            .Append(provider.ClientId)
            .OfType<string>();
}

/// <summary>Marks a start check; the options hold nothing.</summary>
internal sealed class MailboxProviderStart;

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
