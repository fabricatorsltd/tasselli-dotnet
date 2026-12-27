using System.Collections.Immutable;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

public static class ExternalLoginRegistration
{
    /// <summary>
    /// Register trusted drivers once. Products supply source, revision-scoped
    /// secrets, durable intents and completion; OAuth readers are keyed by driver ID.
    /// </summary>
    public static IServiceCollection AddTasselliExternalProviders(
        this IServiceCollection services,
        OidcBffOptions publicOptions,
        params ExternalProviderDriver[] drivers
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(publicOptions);
        ArgumentNullException.ThrowIfNull(drivers);
        publicOptions.Validate();
        if (
            drivers.Length is < 1 or > 32
            || drivers.Any(d => d is null)
            || drivers
                .Select(d => d.Id)
                .Distinct(StringComparer.Ordinal)
                .Count() != drivers.Length
            || services.Any(d => d.ServiceType == typeof(ExternalLoginHost))
        )
        {
            throw new ArgumentException(
                "Register distinct external login drivers once."
            );
        }

        foreach (ExternalProviderDriver driver in drivers)
        {
            // An OAuth answer has no nonce: without PKCE nothing ties the code
            // to the browser that asked for it.
            if (
                driver.Protocol == ExternalLoginProtocol.OAuth2
                && driver.AllowPkceDisabled
            )
            {
                throw new ArgumentException(
                    "An OAuth 2 external login driver always uses PKCE: remove AllowPkceDisabled from the driver, and UsePkce = false from the definitions that select it."
                );
            }
            ImmutableArray<Uri>[] lists =
            [
                driver.AuthorizationOrigins,
                driver.MetadataOrigins,
                driver.KeyOrigins,
                driver.TokenOrigins,
                driver.UserInfoOrigins,
                driver.RevocationOrigins,
            ];
            if (
                !ExternalLoginRules.Text(driver.Id, 64)
                || !Enum.IsDefined(driver.Protocol)
                || !Enum.IsDefined(driver.ClientAuthentication)
                // None authenticates a revocation only; the token endpoint always does.
                || driver.ClientAuthentication
                    == ExternalClientAuthentication.None
                || !Enum.IsDefined(driver.RevocationAuthentication)
                || !Enum.IsDefined(driver.TokenRetention)
                || lists.Any(list =>
                    list.IsDefault
                    || list.Length > 32
                    || list.Any(uri =>
                        !ExternalLoginRules.Https(uri)
                        || uri.AbsolutePath != "/"
                        || uri.Query.Length != 0
                    )
                )
                || driver.RevocationEndpoints.IsDefault
                || driver.RevocationEndpoints.Length > 32
                || driver.RevocationEndpoints.Any(uri =>
                    !ExternalLoginRules.Allowed(uri, driver.RevocationOrigins)
                )
                || driver.Protocol == ExternalLoginProtocol.OAuth2
                    && (
                        driver.AuthorizationEndpoints.IsDefaultOrEmpty
                        || driver.TokenEndpoints.IsDefaultOrEmpty
                        || driver.UserInfoEndpoints.IsDefaultOrEmpty
                        || driver.AuthorizationEndpoints.Length > 32
                        || driver.TokenEndpoints.Length > 32
                        || driver.UserInfoEndpoints.Length > 32
                        || driver.AuthorizationEndpoints.Any(uri =>
                            !ExternalLoginRules.Allowed(
                                uri,
                                driver.AuthorizationOrigins
                            )
                        )
                        || driver.TokenEndpoints.Any(uri =>
                            !ExternalLoginRules.Allowed(
                                uri,
                                driver.TokenOrigins
                            )
                        )
                        || driver.UserInfoEndpoints.Any(uri =>
                            !ExternalLoginRules.Allowed(
                                uri,
                                driver.UserInfoOrigins
                            )
                        )
                    )
                || driver.AuthorizationOrigins.IsEmpty
                || driver.TokenOrigins.IsEmpty
                || (
                    driver.Protocol == ExternalLoginProtocol.OpenIdConnect
                        ? driver.MetadataOrigins.IsEmpty
                            || driver.KeyOrigins.IsEmpty
                        : driver.UserInfoOrigins.IsEmpty
                )
            )
            {
                throw new ArgumentException(
                    "Invalid external login driver policy."
                );
            }
        }
        ExternalProviderDriver[] snapshot = [.. drivers];
        ProviderTokenRegistration.AddSubject(services);
        if (
            snapshot.Any(driver =>
                driver.TokenRetention != ProviderTokenRetention.None
            )
        )
        {
            ProviderTokenRegistration.RequireSink(services);
        }
        ProviderTokenRegistration.AddRevocation(services);
        ProviderTokenRegistration.RequireDriverRevocation(services, snapshot);
        services.AddSingleton(new ExternalRevocationDrivers([.. snapshot]));
        ProviderTokenRegistration.RequireDistinctIds(services);
        services.AddDataProtection();
        services.AddAuthentication();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(provider => new ExternalLoginHost(
            publicOptions,
            snapshot,
            provider.GetRequiredService<IDataProtectionProvider>()
        ));
        services.AddSingleton<ExternalProviderTransport>();
        services.TryAddScoped<IExternalAccountAdmission>(
            provider => new ExternalProviderAdmission(
                provider.GetRequiredService<ExternalLoginHost>(),
                provider.GetRequiredService<IExternalProviderSource>()
            )
        );
        services.AddScoped(provider => new ExternalLoginBridge(
            provider.GetRequiredService<ExternalLoginHost>(),
            provider.GetRequiredService<ExternalProviderTransport>(),
            provider.GetRequiredService<IExternalProviderSource>(),
            provider.GetRequiredService<IExternalProviderSecretSource>(),
            provider.GetRequiredService<IExternalLoginIntentStore>(),
            provider.GetRequiredService<IExternalLoginCompletion>(),
            provider.GetRequiredService<TimeProvider>()
        ));
        return services;
    }

    /// <summary>
    /// Install after trusted BFF-origin and product authentication middleware,
    /// before authorization/endpoints. Anonymous login callbacks remain supported.
    /// Only the shared callback and every path of the form that
    /// ExternalLoginBridge.CallbackPathFor returns are handled. Start requests remain
    /// product-owned, CSRF-protected POSTs using server-admitted tenant/provider keys.
    /// </summary>
    public static IApplicationBuilder UseTasselliExternalLoginCallbacks(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(
            async (http, next) =>
            {
                ExternalLoginHost host =
                    http.RequestServices.GetRequiredService<ExternalLoginHost>();
                if (
                    http.Request.Path != host.CallbackPath
                    && !ExternalLoginRules.IsOwnCallback(http.Request.Path)
                )
                {
                    await next(http);
                    return;
                }
                await http
                    .RequestServices.GetRequiredService<ExternalLoginBridge>()
                    .CallbackAsync(http);
            }
        );
    }
}

/// <summary>
/// The default IExternalAccountAdmission: the namespace's provider is still
/// configured, enabled, under the same driver, protocol and client namespace.
/// </summary>
internal sealed class ExternalProviderAdmission(
    ExternalLoginHost host,
    IExternalProviderSource source
) : IExternalAccountAdmission
{
    public async Task<bool> IsActiveAsync(
        ExternalAccountNamespace account,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(account);
        var key = new ExternalProviderKey(account.TenantId, account.ProviderId);
        ExternalProviderDefinition? definition = await source.GetAsync(
            key,
            cancellationToken
        );
        return definition is { Enabled: true }
            && definition.Key == key
            && definition.DriverId == account.DriverId
            && definition.ClientNamespace == account.ClientNamespace
            && host.Drivers.TryGetValue(
                definition.DriverId,
                out ExternalProviderDriver? driver
            )
            && driver.Protocol == account.Protocol;
    }

    public override string ToString() => "[external provider admission]";
}
