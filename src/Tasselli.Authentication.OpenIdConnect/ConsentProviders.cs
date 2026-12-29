using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

// The providers of one feature. Each feature derives a record of its own, the
// service that finds them.
internal abstract record ConsentProviders(
    ImmutableArray<OidcProvider> Providers
)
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

internal static class ConsentProviderRegistration
{
    // Throws ArgumentException for providers that no consent can use.
    internal static void Validate(ConsentNames names, OidcProvider[] providers)
    {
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
                $"Configure distinct {names.Word} providers."
            );
        }
        foreach (OidcProvider provider in providers)
        {
            Validate(names.Word, provider);
        }
    }

    internal static void AddConsentProviders<TProviders>(
        this IServiceCollection services,
        ConsentNames names,
        TProviders consents,
        string notApart
    )
        where TProviders : ConsentProviders
    {
        services.AddSingleton(consents);
        ProviderTokenRegistration.AddRevocation(services);
        services.AddSingleton(
            new FixedRevocationProviders(consents.Providers, names)
        );
        services
            .AddOptions<ConsentProviderStart<TProviders>>()
            .Validate<IServiceProvider>(
                (_, provider) => AreApartFromSignIn(consents, provider),
                notApart
            )
            .Validate<IServiceProvider>(
                (_, provider) => AreApartFromOthers(names, consents, provider),
                $"A {names.Word} provider has the id of a provider of another consent. Give it an id of its own."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<MailboxTokenEndpoint>();
    }

    private static void Validate(string word, OidcProvider provider)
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
                $"A {word} provider is Google, or Microsoft with one directory or \"organizations\"."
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
                $"A {word} provider cannot set scopes, token retention, native clients or reauthentication."
            );
        }
    }

    // The scheme, the callback, the client secret and the revocation all go by
    // the id. A client or a project that two features may not share is for the
    // feature to refuse: at some providers a revocation ends the consents of both.
    private static bool AreApartFromOthers(
        ConsentNames names,
        ConsentProviders consents,
        IServiceProvider services
    ) =>
        !services
            .GetServices<FixedRevocationProviders>()
            .Where(catalog =>
                catalog.Consent is { } other && other.Word != names.Word
            )
            .SelectMany(catalog => catalog.Providers)
            .Any(provider => consents.Find(provider.Id) is not null);

    // Read at start, so the order of the registrations does not matter. The
    // client ids of runtime providers live in a store: only the ids of their
    // drivers can be compared.
    private static bool AreApartFromSignIn(
        ConsentProviders consents,
        IServiceProvider services
    )
    {
        OidcProvider[] signIn =
        [
            .. services
                .GetServices<FixedRevocationProviders>()
                .Where(catalog => catalog.Consent is null)
                .SelectMany(catalog => catalog.Providers),
        ];
        IEnumerable<string> drivers = services
            .GetServices<ExternalRevocationDrivers>()
            .SelectMany(catalog => catalog.Drivers)
            .Select(driver => driver.Id);
        return !consents.Providers.Any(consent =>
            signIn.Any(provider =>
                provider.Id == consent.Id
                || provider.Profile == consent.Profile
                    && ClientIds(provider)
                        .Any(client =>
                            ConsentProviders.IsSameClient(
                                consent.Profile,
                                client,
                                consent.ClientId
                            )
                        )
            ) || drivers.Contains(consent.Id, StringComparer.Ordinal)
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
internal sealed class ConsentProviderStart<TProviders>
    where TProviders : ConsentProviders;
