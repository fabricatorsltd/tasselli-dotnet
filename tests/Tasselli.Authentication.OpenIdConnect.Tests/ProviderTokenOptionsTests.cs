using System.Collections.Immutable;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// Provider token retention options: the default and every start failure.
public sealed class ProviderTokenOptionsTests
{
    [Theory]
    [InlineData(OidcProviderProfile.Google)]
    [InlineData(OidcProviderProfile.Apple)]
    [InlineData(OidcProviderProfile.Microsoft)]
    public void RetentionIsOffByDefault(OidcProviderProfile profile)
    {
        OidcProvider provider = Provider(profile);

        Assert.Equal(ProviderTokenRetention.None, provider.TokenRetention);
        Assert.False(provider.ForceRefreshToken);
        Assert.False(provider.AllowUnrevocableRetention);
        provider.Validate();
    }

    [Fact]
    public void AnUndefinedRetentionIsRefused()
    {
        Assert.Throws<ArgumentException>(() =>
            (
                Provider(OidcProviderProfile.Google) with
                {
                    TokenRetention = (ProviderTokenRetention)99,
                }
            ).Validate()
        );
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google, ProviderTokenRetention.Revocation)]
    [InlineData(OidcProviderProfile.Google, ProviderTokenRetention.ApiAccess)]
    [InlineData(OidcProviderProfile.Apple, ProviderTokenRetention.Revocation)]
    [InlineData(OidcProviderProfile.Apple, ProviderTokenRetention.ApiAccess)]
    [InlineData(
        OidcProviderProfile.Microsoft,
        ProviderTokenRetention.ApiAccess
    )]
    public void AProviderThatCanKeepTokensValidates(
        OidcProviderProfile profile,
        ProviderTokenRetention retention
    )
    {
        (Provider(profile) with { TokenRetention = retention }).Validate();
    }

    [Theory]
    [InlineData(OidcProviderProfile.Google, ProviderTokenRetention.None)]
    [InlineData(OidcProviderProfile.Apple, ProviderTokenRetention.Revocation)]
    [InlineData(OidcProviderProfile.Apple, ProviderTokenRetention.ApiAccess)]
    [InlineData(
        OidcProviderProfile.Microsoft,
        ProviderTokenRetention.ApiAccess
    )]
    [InlineData(OidcProviderProfile.Microsoft, ProviderTokenRetention.None)]
    public void ForcingARefreshTokenIsGoogleOnlyAndNeedsRetention(
        OidcProviderProfile profile,
        ProviderTokenRetention retention
    )
    {
        Assert.Throws<ArgumentException>(() =>
            (
                Provider(profile) with
                {
                    TokenRetention = retention,
                    ForceRefreshToken = true,
                }
            ).Validate()
        );
        (
            Provider(OidcProviderProfile.Google) with
            {
                TokenRetention = ProviderTokenRetention.Revocation,
                ForceRefreshToken = true,
            }
        ).Validate();
    }

    [Fact]
    public void MicrosoftRevocationRetentionNeedsTheUnrevocableOptIn()
    {
        OidcProvider microsoft = Provider(OidcProviderProfile.Microsoft) with
        {
            TokenRetention = ProviderTokenRetention.Revocation,
        };

        Assert.Throws<ArgumentException>(microsoft.Validate);
        (microsoft with { AllowUnrevocableRetention = true }).Validate();
    }

    [Fact]
    public void RetentionWithoutASinkFailsAtStart()
    {
        var services = new ServiceCollection();
        services.AddTasselliOidc(
            Provider(OidcProviderProfile.Google) with
            {
                TokenRetention = ProviderTokenRetention.Revocation,
            }
        );
        using ServiceProvider without = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            without.GetRequiredService<IOptions<ProviderTokenSinkCheck>>().Value
        );

        services.AddScoped<IProviderTokenSink, NoSink>();
        using ServiceProvider with = services.BuildServiceProvider();

        Assert.NotNull(
            with.GetRequiredService<IOptions<ProviderTokenSinkCheck>>().Value
        );
    }

    [Fact]
    public void NoRetentionAddsNoStartCheck()
    {
        var services = new ServiceCollection();
        services.AddTasselliOidc(Provider(OidcProviderProfile.Google));

        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType
            == typeof(IValidateOptions<ProviderTokenSinkCheck>)
        );
    }

    [Fact]
    public void ADriverWithAnUndefinedRetentionIsRefused()
    {
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliExternalProviders(
                Options(),
                Driver(ProviderTokenRetention.None) with
                {
                    TokenRetention = (ProviderTokenRetention)99,
                }
            )
        );
    }

    [Fact]
    public void ACodeRedemptionClientIdValidatesForAnAppleProviderWithRetention()
    {
        Provider(OidcProviderProfile.Apple, ProviderTokenRetention.Revocation)
            .Validate();
        Provider(OidcProviderProfile.Apple, ProviderTokenRetention.ApiAccess)
            .Validate();
        Assert.Null(
            new OidcNativeClient("ios", ["bundle.id"]).CodeRedemptionClientId
        );
        Assert.Null(
            new OidcNativeTokenExchange("c", "n", "t").AuthorizationCode
        );
    }

    [Theory]
    [InlineData(
        OidcProviderProfile.Apple,
        ProviderTokenRetention.None,
        "TokenRetention"
    )]
    [InlineData(
        OidcProviderProfile.Google,
        ProviderTokenRetention.Revocation,
        "Google"
    )]
    [InlineData(
        OidcProviderProfile.Google,
        ProviderTokenRetention.None,
        "TokenRetention"
    )]
    [InlineData(
        OidcProviderProfile.Microsoft,
        ProviderTokenRetention.ApiAccess,
        "Microsoft"
    )]
    public void ACodeRedemptionClientIdIsRefusedWhereItCannotWork(
        OidcProviderProfile profile,
        ProviderTokenRetention retention,
        string reason
    )
    {
        OidcProvider provider = Provider(profile, retention);

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            provider.Validate()
        );

        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AGoogleCodeRedemptionClientIdMustBeTheWebClientId()
    {
        OidcProvider provider = Provider(OidcProviderProfile.Google) with
        {
            TokenRetention = ProviderTokenRetention.Revocation,
            NativeClients =
            [
                new("android", ["client", "android.client"])
                {
                    ValidAuthorizedParties = ["android.client"],
                    CodeRedemptionClientId = "client",
                },
            ],
        };
        provider.Validate();

        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            (
                provider with
                {
                    NativeClients =
                    [
                        provider.NativeClients[0] with
                        {
                            CodeRedemptionClientId = "android.client",
                        },
                    ],
                }
            ).Validate()
        );

        Assert.Contains("ClientId", error.Message, StringComparison.Ordinal);
        Assert.Contains("Google", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("other.bundle.id")]
    [InlineData("")]
    public void ACodeRedemptionClientIdMustBeOneOfTheValidAudiences(string id)
    {
        OidcProvider provider = Provider(
            OidcProviderProfile.Apple,
            ProviderTokenRetention.Revocation
        );
        provider = provider with
        {
            NativeClients =
            [
                provider.NativeClients[0] with
                {
                    CodeRedemptionClientId = id,
                },
            ],
        };

        Assert.Throws<ArgumentException>(() => provider.Validate());
    }

    [Fact]
    public void ADriverWithRetentionNeedsASinkAtStart()
    {
        var services = new ServiceCollection();
        services.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.Revocation)
        );
        using ServiceProvider without = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            without.GetRequiredService<IOptions<ProviderTokenSinkCheck>>().Value
        );

        services.AddScoped<IProviderTokenSink, NoSink>();
        using ServiceProvider with = services.BuildServiceProvider();

        Assert.NotNull(
            with.GetRequiredService<IOptions<ProviderTokenSinkCheck>>().Value
        );
    }

    [Fact]
    public void ADriverWithoutRetentionAddsNoStartCheck()
    {
        var services = new ServiceCollection();
        services.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.None)
        );

        Assert.Equal(
            ProviderTokenRetention.None,
            new ExternalProviderDriver(
                "d",
                ExternalLoginProtocol.OAuth2
            ).TokenRetention
        );
        Assert.DoesNotContain(services, descriptor =>
            descriptor.ServiceType
            == typeof(IValidateOptions<ProviderTokenSinkCheck>)
        );
    }

    // A fixed provider and a driver with the same id would share the keyed
    // adapter: refused at start when either keeps tokens or has one, in
    // either registration order.
    [Fact]
    public void ASharedIdWithRetentionFailsAtStart()
    {
        var services = new ServiceCollection();
        services.AddScoped<IProviderTokenSink, NoSink>();
        services.AddTasselliOidc(
            Provider(OidcProviderProfile.Google) with
            {
                TokenRetention = ProviderTokenRetention.Revocation,
            }
        );
        services.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.None) with
            {
                Id = "provider",
            }
        );
        using ServiceProvider started = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            started.GetRequiredService<IOptions<ProviderTokenIdCheck>>().Value
        );
    }

    [Fact]
    public void ASharedIdWithAKeyedAdapterFailsAtStart()
    {
        var services = new ServiceCollection();
        services.AddKeyedSingleton<IProviderTokenRevocationAdapter, NoAdapter>(
            "provider"
        );
        services.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.None) with
            {
                Id = "provider",
            }
        );
        services.AddTasselliOidc(Provider(OidcProviderProfile.Google));
        using ServiceProvider started = services.BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() =>
            started.GetRequiredService<IOptions<ProviderTokenIdCheck>>().Value
        );
    }

    [Fact]
    public void ASharedIdWithoutRetentionOrAdapterStartsAndDistinctIdsAddNoCheck()
    {
        var shared = new ServiceCollection();
        shared.AddTasselliOidc(Provider(OidcProviderProfile.Google));
        shared.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.None) with
            {
                Id = "provider",
            }
        );
        using ServiceProvider started = shared.BuildServiceProvider();

        Assert.NotNull(
            started.GetRequiredService<IOptions<ProviderTokenIdCheck>>().Value
        );

        var distinct = new ServiceCollection();
        distinct.AddTasselliOidc(Provider(OidcProviderProfile.Google));
        distinct.AddTasselliExternalProviders(
            Options(),
            Driver(ProviderTokenRetention.None)
        );

        Assert.DoesNotContain(distinct, descriptor =>
            descriptor.ServiceType
            == typeof(IValidateOptions<ProviderTokenIdCheck>)
        );
    }

    private static OidcBffOptions Options() =>
        new(new Uri("https://login.example.test"));

    private static ExternalProviderDriver Driver(
        ProviderTokenRetention retention
    )
    {
        ImmutableArray<Uri> origin = [new("https://issuer.example.test")];
        return new("oidc", ExternalLoginProtocol.OpenIdConnect)
        {
            AuthorizationOrigins = origin,
            TokenOrigins = origin,
            MetadataOrigins = origin,
            KeyOrigins = origin,
            TokenRetention = retention,
        };
    }

    private static OidcProvider Provider(OidcProviderProfile profile) =>
        new(
            "provider",
            profile,
            "client",
            new("https://login.example.test"),
            profile == OidcProviderProfile.Microsoft ? "common" : null
        );

    // A provider with one native client that redeems codes as bundle.id.
    private static OidcProvider Provider(
        OidcProviderProfile profile,
        ProviderTokenRetention retention
    ) =>
        Provider(profile) with
        {
            TokenRetention = retention,
            AllowUnrevocableRetention =
                profile == OidcProviderProfile.Microsoft,
            NativeClients =
            [
                new("ios", ["bundle.id"])
                {
                    CodeRedemptionClientId = "bundle.id",
                },
            ],
        };

    private sealed class NoAdapter : IProviderTokenRevocationAdapter
    {
        public Task<ProviderTokenRevocationResult> RevokeAsync(
            ProviderTokenRevocationContext context,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                new ProviderTokenRevocationResult(
                    ProviderTokenRevocationOutcome.Revoked
                )
            );
    }

    private sealed class NoSink : IProviderTokenSink
    {
        public Task AcceptAsync(
            ProviderTokens tokens,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}
