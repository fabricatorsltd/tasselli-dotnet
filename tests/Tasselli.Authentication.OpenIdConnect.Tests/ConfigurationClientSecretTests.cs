using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The configuration-based client secret sources: exact lookup, fail closed
// and no secret in any error or ToString.
public sealed class ConfigurationClientSecretTests
{
    private const string Canary = "client-secret-canary";

    [Fact]
    public async Task AFixedProviderSecretIsReadByIdAndAMissingOneFailsClosed()
    {
        await using ServiceProvider provider = Services(
            new()
            {
                ["Oidc:ClientSecrets:google"] = Canary,
                ["Oidc:ClientSecrets:blank"] = " ",
            },
            (services, configuration) =>
                services.AddTasselliOidcClientSecrets(
                    configuration.GetSection("Oidc")
                )
        );
        IOidcClientSecretSource source =
            provider.GetRequiredService<IOidcClientSecretSource>();

        Assert.IsType<ConfigurationOidcClientSecretSource>(source);
        Assert.Equal(
            Canary,
            await source.GetAsync("google", CancellationToken.None)
        );
        foreach (string missing in new[] { "apple", "blank", "Google" })
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    source.GetAsync(missing, CancellationToken.None)
                );
            Assert.DoesNotContain(
                Canary,
                error.Message,
                StringComparison.Ordinal
            );
        }
        Assert.DoesNotContain(
            Canary,
            source.ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            Canary,
            provider
                .GetRequiredService<Microsoft.Extensions.Options.IOptions<OidcClientSecretOptions>>()
                .Value.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AClientSecretIsReadByProviderAndClientIdAndFailsClosed()
    {
        await using ServiceProvider provider = Services(
            new()
            {
                ["Oidc:ClientSecrets:apple"] = "web-secret",
                ["Oidc:ClientSecretsByClient:apple:com.example.app"] = Canary,
                ["Oidc:ClientSecretsByClient:apple:blank"] = " ",
            },
            (services, configuration) =>
                services.AddTasselliOidcClientSecrets(
                    configuration.GetSection("Oidc")
                )
        );
        IOidcClientSecretSource source =
            provider.GetRequiredService<IOidcClientSecretSource>();

        Assert.Equal(
            Canary,
            await source.GetAsync(
                "apple",
                "com.example.app",
                CancellationToken.None
            )
        );
        // The first map is read only by the member without a client id, and
        // the second only by the member with one.
        Assert.Equal(
            "web-secret",
            await source.GetAsync("apple", CancellationToken.None)
        );
        foreach (
            (string providerId, string clientId) in new[]
            {
                ("apple", "blank"),
                ("apple", "com.example.App"),
                ("apple", "web-secret"),
                ("google", "com.example.app"),
            }
        )
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    source.GetAsync(
                        providerId,
                        clientId,
                        CancellationToken.None
                    )
                );
            Assert.DoesNotContain(
                Canary,
                error.Message,
                StringComparison.Ordinal
            );
        }
        Assert.DoesNotContain(
            Canary,
            provider
                .GetRequiredService<Microsoft.Extensions.Options.IOptions<OidcClientSecretOptions>>()
                .Value.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ASourceWithoutASecretPerClientThrowsInsteadOfForwarding()
    {
        IOidcClientSecretSource source = new ProviderOnlySource();

        Assert.Equal(
            "provider-secret",
            await source.GetAsync("apple", CancellationToken.None)
        );
        await Assert.ThrowsAsync<NotSupportedException>(() =>
            source.GetAsync("apple", "com.example.app", CancellationToken.None)
        );
    }

    [Fact]
    public async Task ARuntimeSecretMatchesTheExactRevisionWithoutFallback()
    {
        await using ServiceProvider provider = Services(
            new()
            {
                ["External:ClientSecrets:0:TenantId"] = "tenant-a",
                ["External:ClientSecrets:0:ProviderId"] = "discord",
                ["External:ClientSecrets:0:ClientNamespace"] = "app-1",
                ["External:ClientSecrets:0:Revision"] = "1",
                ["External:ClientSecrets:0:Secret"] = Canary,
                // Host-wide configuration has an empty tenant.
                ["External:ClientSecrets:1:ProviderId"] = "discord",
                ["External:ClientSecrets:1:ClientNamespace"] = "app-1",
                ["External:ClientSecrets:1:Revision"] = "1",
                ["External:ClientSecrets:1:Secret"] = "host-wide-secret",
                // Two entries for one revision are ambiguous.
                ["External:ClientSecrets:2:TenantId"] = "tenant-b",
                ["External:ClientSecrets:2:ProviderId"] = "discord",
                ["External:ClientSecrets:2:ClientNamespace"] = "app-1",
                ["External:ClientSecrets:2:Revision"] = "1",
                ["External:ClientSecrets:2:Secret"] = "first",
                ["External:ClientSecrets:3:TenantId"] = "tenant-b",
                ["External:ClientSecrets:3:ProviderId"] = "discord",
                ["External:ClientSecrets:3:ClientNamespace"] = "app-1",
                ["External:ClientSecrets:3:Revision"] = "1",
                ["External:ClientSecrets:3:Secret"] = "second",
            },
            (services, configuration) =>
                services.AddTasselliExternalProviderSecrets(
                    configuration.GetSection("External")
                )
        );
        IExternalProviderSecretSource source =
            provider.GetRequiredService<IExternalProviderSecretSource>();
        var binding = new ExternalProviderBinding(
            new("tenant-a", "discord"),
            "oauth",
            "app-1",
            "1",
            new string('f', 64)
        );

        Assert.Equal(
            Canary,
            await source.GetAsync(binding, CancellationToken.None)
        );
        Assert.Equal(
            "host-wide-secret",
            await source.GetAsync(
                binding with
                {
                    Key = new("", "discord"),
                },
                CancellationToken.None
            )
        );
        foreach (
            ExternalProviderBinding missing in new[]
            {
                binding with
                {
                    Revision = "2",
                },
                binding with
                {
                    ClientNamespace = "app-2",
                },
                binding with
                {
                    Key = new("tenant-c", "discord"),
                },
                binding with
                {
                    Key = new("TENANT-A", "discord"),
                },
                binding with
                {
                    Key = new("tenant-b", "discord"),
                },
            }
        )
        {
            InvalidOperationException error =
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    source.GetAsync(missing, CancellationToken.None)
                );
            Assert.DoesNotContain(
                Canary,
                error.Message,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                "first",
                error.Message,
                StringComparison.Ordinal
            );
        }
        Assert.DoesNotContain(
            Canary,
            source.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void ASecretOfTheMaximumLengthIsValid()
    {
        Assert.True(ClientSecretRegistration.Valid(new string('s', 16_384)));
        Assert.False(ClientSecretRegistration.Valid(new string('s', 16_385)));
    }

    private static ServiceProvider Services(
        Dictionary<string, string?> values,
        Action<IServiceCollection, IConfiguration> register
    )
    {
        IConfiguration configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(values)
            .Build();
        var services = new ServiceCollection();
        register(services, configuration);
        return services.BuildServiceProvider();
    }

    // An existing source: it implements only the member of 0.35.0.
    private sealed class ProviderOnlySource : IOidcClientSecretSource
    {
        public Task<string> GetAsync(
            string providerId,
            CancellationToken cancellationToken
        ) => Task.FromResult("provider-secret");
    }
}
