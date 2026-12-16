using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

/// <summary>Client secrets of fixed OIDC providers, keyed by provider id (OidcProvider.Id).</summary>
public sealed class OidcClientSecretOptions
{
    public Dictionary<string, string> ClientSecrets { get; } =
        new(StringComparer.Ordinal);

    /// <summary>Since 0.36.0: secrets of the OAuth clients of a provider other than its ClientId, such as an Apple bundle id: provider id, then OAuth client id.</summary>
    public Dictionary<
        string,
        Dictionary<string, string>
    > ClientSecretsByClient { get; } = new(StringComparer.Ordinal);

    public override string ToString() => "[OIDC client secret options]";
}

/// <summary>Client secrets of runtime providers, one per exact tenant, provider, client namespace and revision.</summary>
public sealed class ExternalProviderSecretOptions
{
    public List<ExternalProviderSecret> ClientSecrets { get; } = [];

    public override string ToString() => "[external provider secret options]";
}

/// <summary>One runtime provider secret. TenantId is empty for host-wide configuration.</summary>
public sealed class ExternalProviderSecret
{
    public string TenantId { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string ClientNamespace { get; set; } = "";
    public string Revision { get; set; } = "";
    public string Secret { get; set; } = "";

    public override string ToString() => "[external provider secret]";
}

/// <summary>
/// IOidcClientSecretSource over OidcClientSecretOptions, read at each token
/// exchange so a configuration reload rotates the secret. A missing or blank
/// secret fails closed: the code exchange throws and the login is rejected.
/// The secret is never logged or returned in an error. Apple needs a signed
/// client-secret JWT: implement IOidcClientSecretSource with
/// AppleClientSecret.Create for an Apple provider instead.
/// </summary>
public sealed class ConfigurationOidcClientSecretSource(
    IOptionsMonitor<OidcClientSecretOptions> options
) : IOidcClientSecretSource
{
    public Task<string> GetAsync(
        string providerId,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            providerId is not null
            && options.CurrentValue.ClientSecrets.TryGetValue(
                providerId,
                out string? secret
            )
            && ClientSecretRegistration.Valid(secret)
                ? secret!
                : throw new InvalidOperationException(
                    "No client secret is configured for this OIDC provider."
                )
        );

    public Task<string> GetAsync(
        string providerId,
        string oauthClientId,
        CancellationToken cancellationToken
    ) =>
        Task.FromResult(
            providerId is not null
            && oauthClientId is not null
            && options.CurrentValue.ClientSecretsByClient.TryGetValue(
                providerId,
                out Dictionary<string, string>? clients
            )
            && clients is not null
            && clients.TryGetValue(oauthClientId, out string? secret)
            && ClientSecretRegistration.Valid(secret)
                ? secret!
                : throw new InvalidOperationException(
                    "No client secret is configured for this OIDC client."
                )
        );

    public override string ToString() =>
        "[configuration OIDC client secret source]";
}

/// <summary>
/// IExternalProviderSecretSource over ExternalProviderSecretOptions. The entry
/// must match the binding's tenant, provider, client namespace and revision
/// exactly (ordinal); there is no fallback to another revision. A missing,
/// blank or ambiguous entry fails closed. The secret is never logged or
/// returned in an error.
/// </summary>
public sealed class ConfigurationExternalProviderSecretSource(
    IOptionsMonitor<ExternalProviderSecretOptions> options
) : IExternalProviderSecretSource
{
    public Task<string> GetAsync(
        ExternalProviderBinding provider,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(provider);
        ArgumentNullException.ThrowIfNull(provider.Key);
        ExternalProviderSecret[] matches =
        [
            .. options.CurrentValue.ClientSecrets.Where(entry =>
                entry is not null
                && string.Equals(
                    entry.TenantId ?? "",
                    provider.Key.TenantId,
                    StringComparison.Ordinal
                )
                && string.Equals(
                    entry.ProviderId,
                    provider.Key.ProviderId,
                    StringComparison.Ordinal
                )
                && string.Equals(
                    entry.ClientNamespace,
                    provider.ClientNamespace,
                    StringComparison.Ordinal
                )
                && string.Equals(
                    entry.Revision,
                    provider.Revision,
                    StringComparison.Ordinal
                )
            ),
        ];
        return Task.FromResult(
            matches.Length == 1
            && ClientSecretRegistration.Valid(matches[0].Secret)
                ? matches[0].Secret
                : throw new InvalidOperationException(
                    "No single client secret is configured for this external provider revision."
                )
        );
    }

    public override string ToString() =>
        "[configuration external provider secret source]";
}

public static class ClientSecretRegistration
{
    /// <summary>
    /// ConfigurationOidcClientSecretSource as IOidcClientSecretSource, bound
    /// to section (for example a "ClientSecrets" object keyed by provider id
    /// under section). Keep the values in a secret store or environment
    /// variables, not in committed settings.
    /// </summary>
    public static IServiceCollection AddTasselliOidcClientSecrets(
        this IServiceCollection services,
        IConfiguration section
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(section);
        services.Configure<OidcClientSecretOptions>(section);
        services.TryAddSingleton<
            IOidcClientSecretSource,
            ConfigurationOidcClientSecretSource
        >();
        return services;
    }

    /// <summary>
    /// ConfigurationExternalProviderSecretSource as
    /// IExternalProviderSecretSource, bound to section (a "ClientSecrets"
    /// array of TenantId, ProviderId, ClientNamespace, Revision and Secret
    /// under section).
    /// </summary>
    public static IServiceCollection AddTasselliExternalProviderSecrets(
        this IServiceCollection services,
        IConfiguration section
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(section);
        services.Configure<ExternalProviderSecretOptions>(section);
        services.TryAddSingleton<
            IExternalProviderSecretSource,
            ConfigurationExternalProviderSecretSource
        >();
        return services;
    }

    internal static bool Valid(string? secret) =>
        !string.IsNullOrWhiteSpace(secret)
        && secret.Length <= 16_384
        && !secret.Any(char.IsControl);
}
