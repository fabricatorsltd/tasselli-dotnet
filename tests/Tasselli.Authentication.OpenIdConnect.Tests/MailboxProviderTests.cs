using System.Net;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Mailing;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

public sealed class MailboxProviderTests
{
    private const string MicrosoftClient =
        "6f1a7c1e-93f5-4a0b-8b0f-7a1c2d3e4f50";
    private static readonly Uri Origin = new("https://app.example.test");
    private static readonly OidcProvider Microsoft = new(
        "microsoft-mail",
        OidcProviderProfile.Microsoft,
        MicrosoftClient,
        Origin,
        "organizations"
    );
    private static readonly OidcProvider Google = new(
        "google-mail",
        OidcProviderProfile.Google,
        "google-mail-client",
        Origin
    );

    private static readonly Dictionary<string, OidcProvider> RefusedProviders =
        new()
        {
            {
                "Apple",
                new("apple", OidcProviderProfile.Apple, "client", Origin)
            },
            { "common", Microsoft with { MicrosoftTenantId = "common" } },
            { "consumers", Microsoft with { MicrosoftTenantId = "consumers" } },
            {
                "the directory of personal accounts",
                Microsoft with
                {
                    MicrosoftTenantId = OidcProvider.MicrosoftConsumerTenant,
                }
            },
            {
                "scopes",
                Google with
                {
                    Scopes = ["openid", "email", "profile", "more"],
                }
            },
            { "fewer scopes", Google with { Scopes = ["openid"] } },
            {
                "retention",
                Google with
                {
                    TokenRetention = ProviderTokenRetention.Revocation,
                }
            },
            {
                "unrevocable retention",
                Microsoft with
                {
                    AllowUnrevocableRetention = true,
                }
            },
            {
                "native clients",
                Google with
                {
                    NativeClients = [new("ios", ["native-client"])],
                }
            },
            {
                "reauthentication",
                Google with
                {
                    SupportsReauthentication = true,
                }
            },
            { "an invalid id", Google with { Id = "Google" } },
        };

    public static TheoryData<string> Refused => [.. RefusedProviders.Keys];

    [Theory]
    [MemberData(nameof(Refused))]
    public void AProviderThatCannotServeMailboxesIsRefused(string why)
    {
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliMailboxProviders(
                RefusedProviders[why]
            )
        );
    }

    [Fact]
    public void ProvidersAreDistinctAndRegisteredOnce()
    {
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliMailboxProviders()
        );
        Assert.Throws<ArgumentException>(() =>
            new ServiceCollection().AddTasselliMailboxProviders(Google, Google)
        );
        IServiceCollection services =
            new ServiceCollection().AddTasselliMailboxProviders(
                Microsoft,
                Google,
                Microsoft with
                {
                    Id = "one-directory",
                    MicrosoftTenantId = Guid.NewGuid().ToString("D"),
                }
            );
        Assert.Throws<InvalidOperationException>(() =>
            services.AddTasselliMailboxProviders(Google)
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheStartRefusesAnIdOrAClientOfASignInProvider(
        bool signInFirst
    )
    {
        foreach (
            OidcProvider signIn in new[]
            {
                // The very same one, which record equality would hide.
                Google,
                Google with
                {
                    ClientId = "another-client",
                },
                Google with
                {
                    Id = "google",
                },
                Microsoft with
                {
                    Id = "microsoft",
                    MicrosoftTenantId = "common",
                    ClientId = MicrosoftClient.ToUpperInvariant(),
                },
                // The mailbox client is one of the mobile app's.
                Google with
                {
                    Id = "google",
                    ClientId = "sign-in",
                    NativeClients = [new("android", [Google.ClientId])],
                },
                Google with
                {
                    Id = "google",
                    ClientId = "sign-in",
                    NativeClients =
                    [
                        new("android", ["sign-in"])
                        {
                            ValidAuthorizedParties = [Google.ClientId],
                        },
                    ],
                },
            }
        )
        {
            OptionsValidationException error =
                await Assert.ThrowsAsync<OptionsValidationException>(() =>
                    StartAsync(signInFirst, signIn)
                );
            Assert.Contains("sign-in provider", error.Message);
        }
        await StartAsync(
            signInFirst,
            Google with
            {
                Id = "google",
                // Google compares them with their case.
                ClientId = "Google-mail-client",
                NativeClients = [new("ios", ["ios-client"])],
            },
            Microsoft with
            {
                Id = "microsoft",
                ClientId = Guid.NewGuid().ToString("D"),
            }
        );
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheStartRefusesTheIdOfARuntimeDriver(bool driverFirst)
    {
        async Task WithDriverAsync(string id)
        {
            HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
                new()
            );
            if (!driverFirst)
            {
                builder.Services.AddTasselliMailboxProviders(Google);
            }
            builder.Services.AddTasselliExternalProviders(
                new OidcBffOptions(Origin),
                new ExternalProviderDriver(
                    id,
                    ExternalLoginProtocol.OpenIdConnect
                )
                {
                    AuthorizationOrigins = [new("https://idp.example.test")],
                    MetadataOrigins = [new("https://idp.example.test")],
                    KeyOrigins = [new("https://idp.example.test")],
                    TokenOrigins = [new("https://idp.example.test")],
                }
            );
            if (driverFirst)
            {
                builder.Services.AddTasselliMailboxProviders(Google);
            }
            await RunAsync(builder);
        }
        await WithDriverAsync("other");
        await Assert.ThrowsAsync<OptionsValidationException>(() =>
            WithDriverAsync(Google.Id)
        );
    }

    [Fact]
    public async Task MailboxProvidersAddNoSchemeAndLeaveReauthenticationToSignIn()
    {
        ServiceCollection services = new();
        services.AddTasselliMailboxProviders(Google, Microsoft);
        Assert.DoesNotContain(services, service =>
            service.ServiceType == typeof(IAuthenticationSchemeProvider)
            || service.ServiceType == typeof(IReauthenticationProviderCatalog)
        );
        services.AddLogging();
        services.AddTasselliOidc(
            Google with
            {
                Id = "google",
                ClientId = "sign-in",
                SupportsReauthentication = true,
            }
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Equal<string>(
            ["google"],
            provider
                .GetRequiredService<IReauthenticationProviderCatalog>()
                .ProviderIds
        );
        Assert.DoesNotContain(
            await provider
                .GetRequiredService<IAuthenticationSchemeProvider>()
                .GetAllSchemesAsync(),
            scheme => scheme.Name == Google.Scheme
        );
    }

    [Fact]
    public void AHostThatOnlySignsInHasNoMailboxService()
    {
        ServiceCollection services = new();
        services.AddTasselliOidc(Google);
        Assert.DoesNotContain(services, service =>
            service.ServiceType == typeof(MailboxProviders)
            || service.ServiceType == typeof(MailboxTokenEndpoint)
            || service.ServiceType == typeof(MailboxGrants)
            || service.ServiceType == typeof(IMailboxGrantRenewal)
        );
    }

    [Fact]
    public async Task TheRevocationKnowsTheMailboxProviders()
    {
        using var google = new RevocationProvider();
        ServiceCollection services = new();
        services.AddSingleton(_ => new FixedRevocationTransport(_ => google));
        services.AddTasselliMailboxProviders(Google, Microsoft);
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        async Task<ProviderTokenRevocationOutcome> RevokeAsync(string id) =>
            (
                await scope
                    .ServiceProvider.GetRequiredService<IProviderTokenRevocation>()
                    .RevokeAsync(
                        new(
                            new(id, "https://issuer.example.test", "subject"),
                            "client",
                            "refresh-token",
                            ProviderTokenType.RefreshToken
                        ),
                        default
                    )
            ).Outcome;
        Assert.Equal(
            ProviderTokenRevocationOutcome.Revoked,
            await RevokeAsync(Google.Id)
        );
        Assert.Equal(
            ProviderTokenRevocationOutcome.Unsupported,
            await RevokeAsync(Microsoft.Id)
        );
        Assert.Equal(
            FixedRevocationTransport.Google,
            Assert.Single(google.Seen).Uri
        );
    }

    [Fact]
    public void TheScopesAreTheWholeSetOfEachCase()
    {
        const string small =
            "openid profile offline_access User.Read Mail.Send";
        Assert.Equal(small, Scopes(OidcProviderProfile.Microsoft, false));
        Assert.Equal(
            small + " Mail.ReadWrite",
            Scopes(OidcProviderProfile.Microsoft, true)
        );
        foreach (bool large in new[] { true, false })
        {
            Assert.Equal(
                "openid email https://www.googleapis.com/auth/gmail.send",
                Scopes(OidcProviderProfile.Google, large)
            );
        }
        static string Scopes(OidcProviderProfile profile, bool large) =>
            string.Join(
                ' ',
                MailboxScopes.For(profile, MailCapability.Send, large)
            );
        foreach (
            MailCapability capability in new[]
            {
                MailCapability.None,
                MailCapability.Read,
                MailCapability.Send | MailCapability.Read,
            }
        )
        {
            Assert.Throws<ArgumentException>(() =>
                MailboxScopes.For(OidcProviderProfile.Google, capability, true)
            );
        }
        Assert.Throws<ArgumentException>(() =>
            MailboxScopes.For(
                OidcProviderProfile.Apple,
                MailCapability.Send,
                true
            )
        );
    }

    [Theory]
    [InlineData(MailCapability.Send, false, "Send")]
    [InlineData(MailCapability.Send, true, "Send ReadWrite")]
    [InlineData(MailCapability.Read, false, "Read")]
    // Large messages mean nothing to a mailbox that only reads.
    [InlineData(MailCapability.Read, true, "Read")]
    [InlineData(MailCapability.ListFolders, true, "Read")]
    [InlineData(MailCapability.Read | MailCapability.ListFolders, true, "Read")]
    [InlineData(MailCapability.Send | MailCapability.Read, false, "Send Read")]
    [InlineData(
        MailCapability.Send | MailCapability.Read,
        true,
        "Send ReadWrite Read"
    )]
    public void MicrosoftIsAskedForWhatTheCapabilitiesNeedAndNoMore(
        MailCapability capabilities,
        bool large,
        string mail
    )
    {
        foreach (bool shared in new[] { false, true })
        {
            Assert.Equal<string>(
                [
                    "openid",
                    "profile",
                    "offline_access",
                    "User.Read",
                    .. mail.Split(' ')
                        .Select(name =>
                            "Mail." + name + (shared ? ".Shared" : "")
                        ),
                ],
                MailboxScopes.For(
                    OidcProviderProfile.Microsoft,
                    capabilities,
                    large,
                    shared
                )
            );
        }
    }

    [Theory]
    [InlineData(MailCapability.None)]
    [InlineData(MailCapability.VerifyConnection)]
    [InlineData(MailCapability.Send | MailCapability.ListFolders)]
    [InlineData(MailCapability.Read | MailCapability.VerifyConnection)]
    [InlineData((MailCapability)16)]
    public void OtherCapabilitiesHaveNoScopes(MailCapability capabilities) =>
        Assert.Throws<ArgumentException>(() =>
            MailboxScopes.For(OidcProviderProfile.Microsoft, capabilities, true)
        );

    [Fact]
    public async Task TheEndpointReadsACodeAnswerAndKeepsOneClientForMicrosoft()
    {
        using var microsoft = new RevocationProvider(_ =>
            RevocationProvider.Json(
                HttpStatusCode.OK,
                """
                {"token_type":"bearer","expires_in":"3600","scope":"openid Mail.Send",
                 "access_token":"access","refresh_token":"refresh","id_token":"a.b.c"}
                """
            )
        );
        int clients = 0;
        using var transport = new FixedRevocationTransport(_ =>
        {
            clients++;
            return microsoft;
        });
        var clock = new ManualTime();
        var endpoint = new MailboxTokenEndpoint(transport, clock);
        string directory = Guid.NewGuid().ToString("D");
        MailboxTokenAnswer answer = await PostAsync("organizations");
        await PostAsync(directory);
        await PostAsync(Guid.NewGuid().ToString("D"));

        Assert.Equal("access", answer.RevealAccessToken());
        Assert.Equal("refresh", answer.RevealRefreshToken());
        Assert.Equal("a.b.c", answer.RevealIdToken());
        Assert.Equal(["openid", "Mail.Send"], answer.Scopes);
        Assert.Equal(clock.Now.AddHours(1), answer.ExpiresAt);
        Assert.Equal("[mailbox token answer]", answer.ToString());
        Assert.Equal(1, clients);
        Assert.Equal(
            "https://login.microsoftonline.com/"
                + directory
                + "/oauth2/v2.0/token",
            microsoft.Seen.ElementAt(1).Uri.AbsoluteUri
        );
        foreach (
            string tenant in new[]
            {
                "",
                "common",
                "../evil",
                "//evil.example.test",
                Guid.Empty.ToString("D"),
                directory.ToUpperInvariant() + "?",
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(() =>
                PostAsync(tenant)
            );
        }
        Assert.Equal(3, microsoft.Seen.Count);

        Task<MailboxTokenAnswer> PostAsync(string tenant) =>
            endpoint.PostAsync(
                Microsoft,
                tenant,
                [new("grant_type", "authorization_code"), new("code", "code")],
                "secret",
                default
            );
    }

    private static Task StartAsync(
        bool signInFirst,
        params OidcProvider[] signIn
    )
    {
        HostApplicationBuilder builder = Host.CreateEmptyApplicationBuilder(
            new()
        );
        if (signInFirst)
        {
            builder.Services.AddTasselliOidc(signIn);
        }
        builder.Services.AddTasselliMailboxProviders(Google, Microsoft);
        if (!signInFirst)
        {
            builder.Services.AddTasselliOidc(signIn);
        }
        return RunAsync(builder);
    }

    private static async Task RunAsync(HostApplicationBuilder builder)
    {
        using IHost host = builder.Build();
        await host.StartAsync();
        await host.StopAsync();
    }
}
