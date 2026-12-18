using System.Collections.Immutable;
using System.Globalization;
using System.Reflection;
using System.Text.Json;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.OpenIdConnect;

namespace Tasselli.Integrations.Tests;

// The provider token contracts (RFC 0009): redaction, serialization, bounds,
// the account key of fixed and runtime identities and the subject holder.
public sealed class ProviderTokenContractTests
{
    private const string Refresh = "refresh-token-canary";
    private const string Access = "access-token-canary";

    [Fact]
    public void ProviderTokensAreRedactedInTextAndJson()
    {
        ProviderTokens tokens = Tokens(["email", "openid"]);

        Assert.Equal("[provider tokens]", tokens.ToString());
        string json = JsonSerializer.Serialize(tokens);
        Assert.DoesNotContain(Refresh, json, StringComparison.Ordinal);
        Assert.DoesNotContain(Access, json, StringComparison.Ordinal);
        Assert.DoesNotContain("RefreshToken", json, StringComparison.Ordinal);
        Assert.DoesNotContain("AccessToken\"", json, StringComparison.Ordinal);
        Assert.Contains("OAuthClientId", json, StringComparison.Ordinal);
        Assert.Equal(Refresh, tokens.RevealRefreshToken());
        Assert.Equal(Access, tokens.RevealAccessToken());
        Assert.Equal("email openid", string.Join(' ', tokens.Scopes));
    }

    // Log destructuring (Serilog's @) and serializers that ignore the
    // System.Text.Json attributes read every public property and field.
    [Fact]
    public void NoPublicPropertyOfTheTokenCarriersReturnsAToken()
    {
        object[] carriers =
        [
            Tokens(["email", "openid"]),
            new ProviderTokenCapture.CapturedTokens(
                "client-id",
                Refresh,
                Access,
                "3600",
                "email",
                ["email"]
            ),
            new ProviderTokenRevocationRequest(
                new("apple", "https://appleid.apple.com", "subject"),
                "com.example.app",
                Refresh,
                ProviderTokenType.RefreshToken
            ),
        ];

        foreach (object carrier in carriers)
        {
            Type type = carrier.GetType();
            BindingFlags visible = BindingFlags.Public | BindingFlags.Instance;
            // No string member named like a token, whatever it holds.
            Assert.DoesNotContain(
                type.GetProperties(visible),
                property =>
                    property.PropertyType == typeof(string)
                    && property.Name.EndsWith(
                        "Token",
                        StringComparison.Ordinal
                    )
            );
            Assert.DoesNotContain(
                type.GetFields(visible),
                field =>
                    field.FieldType == typeof(string)
                    && field.Name.EndsWith("Token", StringComparison.Ordinal)
            );
            IEnumerable<object?> values =
            [
                .. type.GetProperties(visible)
                    .Select(property => property.GetValue(carrier)),
                .. type.GetFields(visible)
                    .Select(field => field.GetValue(carrier)),
            ];
            foreach (object? value in values)
            {
                string text = Convert.ToString(
                    value,
                    CultureInfo.InvariantCulture
                ) ?? "";
                Assert.DoesNotContain(Refresh, text, StringComparison.Ordinal);
                Assert.DoesNotContain(Access, text, StringComparison.Ordinal);
            }
        }
    }

    [Fact]
    public void ProviderTokensWithoutScopesHaveAnEmptyScopeList()
    {
        ProviderTokens tokens = Tokens(default);

        Assert.False(tokens.Scopes.IsDefault);
        Assert.Empty(tokens.Scopes);
    }

    [Fact]
    public void ARevocationRequestIsRedactedInTextAndJson()
    {
        var request = new ProviderTokenRevocationRequest(
            new("apple", "https://appleid.apple.com", "subject"),
            "com.example.app",
            Refresh,
            ProviderTokenType.RefreshToken
        );

        Assert.Equal("[provider token revocation request]", request.ToString());
        string json = JsonSerializer.Serialize(request);
        Assert.DoesNotContain(Refresh, json, StringComparison.Ordinal);
        Assert.Contains("com.example.app", json, StringComparison.Ordinal);
        Assert.Equal(Refresh, request.RevealToken());
        Assert.Equal("[provider account key]", request.Account.ToString());
    }

    [Theory]
    [InlineData("", "token", ProviderTokenType.RefreshToken)]
    [InlineData(" ", "token", ProviderTokenType.RefreshToken)]
    [InlineData("client", "", ProviderTokenType.RefreshToken)]
    [InlineData("client", "to\nken", ProviderTokenType.AccessToken)]
    [InlineData("cli\u0000ent", "token", ProviderTokenType.AccessToken)]
    [InlineData("client", "token", (ProviderTokenType)0)]
    [InlineData("client", "token", (ProviderTokenType)3)]
    public void ARevocationRequestOutsideTheBoundsIsRefused(
        string client,
        string token,
        ProviderTokenType type
    )
    {
        Assert.Throws<ArgumentException>(() =>
            new ProviderTokenRevocationRequest(
                new("apple", "issuer", "subject"),
                client,
                token,
                type
            )
        );
    }

    [Fact]
    public void ARevocationRequestHasTheDocumentedLengthLimits()
    {
        var account = new ProviderAccountKey("apple", "issuer", "subject");

        _ = new ProviderTokenRevocationRequest(
            account,
            new string('c', 256),
            new string('t', 16_384),
            ProviderTokenType.AccessToken
        );
        Assert.Throws<ArgumentException>(() =>
            new ProviderTokenRevocationRequest(
                account,
                new string('c', 257),
                "token",
                ProviderTokenType.AccessToken
            )
        );
        Assert.Throws<ArgumentException>(() =>
            new ProviderTokenRevocationRequest(
                account,
                "client",
                new string('t', 16_385),
                ProviderTokenType.AccessToken
            )
        );
        Assert.Throws<ArgumentNullException>(() =>
            new ProviderTokenRevocationRequest(
                null!,
                "client",
                "token",
                ProviderTokenType.AccessToken
            )
        );
    }

    [Fact]
    public void AFixedIdentityGivesItsAccountKeyWithoutANamespace()
    {
        var key = ProviderAccountKey.Of(
            new OidcExternalIdentity(
                "google",
                "https://accounts.google.com",
                "subject-1",
                "ada@example.test",
                true,
                DateTimeOffset.UnixEpoch,
                null
            )
        );

        Assert.Equal("google", key.ProviderId);
        Assert.Equal("https://accounts.google.com", key.Issuer);
        Assert.Equal("subject-1", key.Subject);
        Assert.Null(key.ExternalAccount);
        Assert.Equal("[provider account key]", key.ToString());
    }

    [Theory]
    [InlineData(ExternalLoginProtocol.OpenIdConnect)]
    [InlineData(ExternalLoginProtocol.OAuth2)]
    public void ARuntimeIdentityGivesTheLinkProviderIdAndTheNamespace(
        ExternalLoginProtocol protocol
    )
    {
        var binding = new ExternalProviderBinding(
            new("tenant-a", "discord"),
            "driver",
            "app-1",
            "1",
            new string('f', 64)
        );
        var identity = new ExternalLoginIdentity(
            protocol,
            "https://issuer.example.test",
            "subject-2"
        );
        var account = ExternalAccountNamespace.Of(protocol, binding);

        var key = ProviderAccountKey.Of(identity, protocol, binding);

        Assert.Equal(account.LinkProviderId, key.ProviderId);
        Assert.StartsWith(
            "external.",
            key.ProviderId,
            StringComparison.Ordinal
        );
        Assert.Equal("https://issuer.example.test", key.Issuer);
        Assert.Equal("subject-2", key.Subject);
        Assert.Equal(account, key.ExternalAccount);
    }

    [Fact]
    public void TheSubjectHolderStartsEmptyAndKeepsItsFirstSubject()
    {
        var holder = new ProviderTokenSubject();
        var subject = new AuthenticationSubject("product", Guid.NewGuid());

        Assert.Null(holder.Subject);
        holder.Set(subject);
        holder.Set(subject with { });
        Assert.Equal(subject, holder.Subject);
        Assert.Equal("[provider token subject]", holder.ToString());

        Assert.Throws<ArgumentNullException>(() => holder.Set(null!));
        Assert.Equal(subject, holder.Subject);
    }

    [Fact]
    public void TwoSubjectsInOneRequestLeaveTheTokensWithNone()
    {
        var holder = new ProviderTokenSubject();
        var subject = new AuthenticationSubject("product", Guid.NewGuid());
        holder.Set(subject);

        Assert.Throws<InvalidOperationException>(() =>
            holder.Set(new("product", Guid.NewGuid()))
        );
        // Neither subject may own the tokens, even when the caller swallows
        // the exception or names the first one again.
        Assert.Null(holder.Subject);
        Assert.Throws<InvalidOperationException>(() => holder.Set(subject));
        Assert.Null(holder.Subject);
    }

    private static ProviderTokens Tokens(ImmutableArray<string> scopes) =>
        new(
            new("google", "https://accounts.google.com", "subject-1"),
            "client-id",
            OidcLoginPurpose.Login,
            "context-1",
            ProviderTokenOrigin.Redirect,
            DateTimeOffset.UnixEpoch,
            new AuthenticationSubject("product", Guid.NewGuid()),
            Refresh,
            Access,
            DateTimeOffset.UnixEpoch.AddHours(1),
            scopes
        );
}
