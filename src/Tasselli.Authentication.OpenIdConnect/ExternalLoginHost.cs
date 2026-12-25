using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal sealed class ExternalLoginHost : IDisposable
{
    private readonly MemoryCache _metadata = new(
        new MemoryCacheOptions { SizeLimit = 128 }
    );
    internal OidcBffOptions Public { get; }
    internal IReadOnlyDictionary<
        string,
        ExternalProviderDriver
    > Drivers { get; }
    internal PropertiesDataFormat State { get; }
    internal PropertiesDataFormat TestResult { get; }
    internal string CallbackPath => ExternalLoginRules.SharedCallback;

    internal ExternalLoginHost(
        OidcBffOptions publicOptions,
        ExternalProviderDriver[] drivers,
        IDataProtectionProvider protection
    )
    {
        Public = publicOptions;
        Drivers = drivers.ToDictionary(d => d.Id, StringComparer.Ordinal);
        State = new PropertiesDataFormat(
            // Frozen pre-rename value: stored and in-flight data use it.
            protection.CreateProtector("Foundation.ExternalLogin.State", "v1")
        );
        TestResult = new PropertiesDataFormat(
            protection.CreateProtector("Tasselli.ExternalLogin.Test", "v1")
        );
    }

    public void Dispose() => _metadata.Dispose();

    internal ConfigurationManager<OpenIdConnectConfiguration> Configuration(
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderTransport transport,
        ExternalProviderBinding binding
    )
    {
        // Bounded across all tenants/revisions; entries contain only public metadata.
        return _metadata.GetOrCreate(binding, entry =>
        {
            entry.Size = 1;
            entry.SlidingExpiration = TimeSpan.FromMinutes(5);
            entry.AbsoluteExpirationRelativeToNow = TimeSpan.FromMinutes(15);
            return Discovery(definition, driver, transport);
        })!;
    }

    // A connection test reads through one of its own, so it neither uses nor
    // refreshes the shared copy.
    internal static ConfigurationManager<OpenIdConnectConfiguration> Discovery(
        ExternalProviderDefinition definition,
        ExternalProviderDriver driver,
        ExternalProviderTransport transport,
        ExternalLoginTestRun? test = null
    ) =>
        new(
            definition.MetadataAddress!.AbsoluteUri,
            new ExternalConfigurationRetriever(definition, driver, test),
            new ExternalDocumentRetriever(
                transport,
                driver,
                definition.MetadataAddress
            )
        );
}
