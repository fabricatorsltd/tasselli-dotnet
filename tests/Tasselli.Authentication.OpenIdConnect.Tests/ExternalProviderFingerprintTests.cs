using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The binding fingerprint keys durable intents and secrets: the members added
// for provider tokens leave it as 0.35.0 computed it while they are unset.
public sealed class ExternalProviderFingerprintTests
{
    private const string Origin = "https://issuer.example.test";

    [Fact]
    public void AnOidcProviderKeepsTheFingerprintOf0350()
    {
        Assert.Equal(
            "a451f9816dc79aedb86480428df3a286ede755f6a4470ccd5e2cd0f4324e9633",
            ExternalLoginRules.Bind(OidcDefinition(), OidcDriver()).Fingerprint
        );
    }

    [Fact]
    public void AnOAuthProviderKeepsTheFingerprintOf0350()
    {
        Assert.Equal(
            "68ed0f0557539617874d2b661e6771d84d1094ed7b5f60b385dda18fd3c06009",
            ExternalLoginRules
                .Bind(OAuthDefinition(), OAuthDriver())
                .Fingerprint
        );
    }

    [Fact]
    public void EachSetRevocationMemberChangesTheFingerprint()
    {
        ExternalProviderDriver driver = OAuthDriver();
        ExternalProviderDefinition definition = OAuthDefinition();
        string unset = ExternalLoginRules.Bind(definition, driver).Fingerprint;

        foreach (
            (
                ExternalProviderDefinition value,
                ExternalProviderDriver policy
            ) in new[]
            {
                (
                    definition,
                    driver with
                    {
                        TokenRetention = ProviderTokenRetention.Revocation,
                    }
                ),
                (
                    definition,
                    driver with
                    {
                        RevocationEndpoints = [new(Origin + "/revoke")],
                    }
                ),
                (definition, driver with { RevocationOrigins = [new(Origin)] }),
                (
                    definition,
                    driver with
                    {
                        RevocationAuthentication =
                            ExternalClientAuthentication.None,
                    }
                ),
                (definition, driver with { AllowUnrevocableRetention = true }),
                (
                    definition with
                    {
                        RevocationEndpoint = new Uri(Origin + "/revoke"),
                    },
                    driver
                ),
            }
        )
        {
            Assert.NotEqual(
                unset,
                ExternalLoginRules.Bind(value, policy).Fingerprint
            );
        }
    }

    [Fact]
    public void TheAccountChoiceChangesTheFingerprintOnlyWhenItIsSet()
    {
        foreach (
            (
                ExternalProviderDefinition value,
                ExternalProviderDriver policy
            ) in new[]
            {
                (OidcDefinition(), OidcDriver()),
                (OAuthDefinition(), OAuthDriver()),
            }
        )
        {
            string unset = ExternalLoginRules.Bind(value, policy).Fingerprint;

            Assert.Equal(
                unset,
                ExternalLoginRules
                    .Bind(value with { SupportsAccountChoice = false }, policy)
                    .Fingerprint
            );
            Assert.NotEqual(
                unset,
                ExternalLoginRules
                    .Bind(value with { SupportsAccountChoice = true }, policy)
                    .Fingerprint
            );
        }
    }

    [Fact]
    public void TheOwnCallbackChangesTheFingerprintOnlyWhenItIsSet()
    {
        foreach (
            (
                ExternalProviderDefinition value,
                ExternalProviderDriver policy
            ) in new[]
            {
                (OidcDefinition(), OidcDriver()),
                (OAuthDefinition(), OAuthDriver()),
            }
        )
        {
            string unset = ExternalLoginRules.Bind(value, policy).Fingerprint;

            Assert.Equal(
                unset,
                ExternalLoginRules
                    .Bind(value with { UseOwnCallback = false }, policy)
                    .Fingerprint
            );
            Assert.NotEqual(
                unset,
                ExternalLoginRules
                    .Bind(value with { UseOwnCallback = true }, policy)
                    .Fingerprint
            );
        }
    }

    private static ExternalProviderDriver OidcDriver() =>
        new("oidc", ExternalLoginProtocol.OpenIdConnect)
        {
            AuthorizationOrigins = [new(Origin)],
            MetadataOrigins = [new(Origin)],
            KeyOrigins = [new(Origin)],
            TokenOrigins = [new(Origin)],
        };

    private static ExternalProviderDefinition OidcDefinition() =>
        new(
            new("tenant", "provider"),
            "oidc",
            "ns",
            "1",
            "runtime-client",
            new Uri(Origin)
        )
        {
            MetadataAddress = new Uri(
                Origin + "/.well-known/openid-configuration"
            ),
            Scopes = ["openid", "email"],
        };

    private static ExternalProviderDriver OAuthDriver() =>
        new("oauth", ExternalLoginProtocol.OAuth2)
        {
            AuthorizationOrigins = [new(Origin)],
            TokenOrigins = [new(Origin)],
            UserInfoOrigins = [new(Origin)],
            AuthorizationEndpoints = [new(Origin + "/authorize")],
            TokenEndpoints = [new(Origin + "/token")],
            UserInfoEndpoints = [new(Origin + "/me")],
        };

    private static ExternalProviderDefinition OAuthDefinition() =>
        new(
            new("tenant", "provider"),
            "oauth",
            "ns",
            "1",
            "runtime-client",
            new Uri(Origin)
        )
        {
            AuthorizationEndpoint = new Uri(Origin + "/authorize"),
            TokenEndpoint = new Uri(Origin + "/token"),
            UserInfoEndpoint = new Uri(Origin + "/me"),
            Scopes = ["read"],
        };
}
