using System.Net;
using Fabricators.Application.Security.OpenIdConnect;
using Fabricators.Authentication.OpenIdConnect;

namespace Fabricators.Integrations.Tests;

public sealed class ExternalRuntimeLoginTests
{
    private static readonly string[] DuplicateFlags = ["true", "false"];

    [Fact]
    public async Task RuntimeOidcCompletesWithTenantScopedProviderBinding()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        ValidatedExternalLogin login = Assert.Single(fixture.Completion.Logins);
        Assert.Equal("tenant-a", login.Intent.Provider.Key.TenantId);
        Assert.Equal("same", login.Intent.Provider.Key.ProviderId);
        Assert.Equal("client-tenant-a", login.Intent.Provider.ClientNamespace);
        Assert.Equal(
            ExternalLoginProtocol.OpenIdConnect,
            login.Identity.Protocol
        );
        Assert.Equal("oidc-subject", login.Identity.Subject);
        Assert.Equal("OIDC User", login.Identity.DisplayName);
        Assert.Equal(
            new Uri("https://images.example.test/oidc.png"),
            login.Identity.PictureUrl
        );
        Assert.Null(login.Identity.EmailDomainOwnerVerified);
        Assert.Null(login.Identity.IsPrivateEmail);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("xms_edov", true, true)]
    [InlineData("xms_edov", false, false)]
    [InlineData("xms_edov", "true", true)]
    [InlineData("is_private_email", true, true)]
    [InlineData("is_private_email", false, false)]
    [InlineData("is_private_email", "true", true)]
    [InlineData("xms_edov", "yes", null)]
    [InlineData("xms_edov", 1, null)]
    [InlineData("is_private_email", "True", null)]
    [InlineData("is_private_email", 0, null)]
    public async Task RuntimeOidcReadsSignedBooleanEmailClaims(
        string claim,
        object value,
        bool? expected
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.ProfileClaims.Add(claim, value);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        if (expected is null)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            Assert.Empty(fixture.Completion.Logins);
            Assert.Equal(1, fixture.PendingIntents);
            return;
        }
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(0, fixture.PendingIntents);
        ExternalLoginIdentity identity = Assert
            .Single(fixture.Completion.Logins)
            .Identity;
        Assert.Equal(
            expected,
            claim == "xms_edov"
                ? identity.EmailDomainOwnerVerified
                : identity.IsPrivateEmail
        );
    }

    [Theory]
    [InlineData("xms_edov")]
    [InlineData("is_private_email")]
    public async Task RuntimeOidcRejectsDuplicatedBooleanEmailClaim(
        string claim
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.ProfileClaims.Add(claim, DuplicateFlags);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.PendingIntents);
    }

    [Fact]
    public async Task SameProviderIdDoesNotCrossTenantAtCompletion()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.Source.Set(
            fixture.Oidc("tenant-a", "same") with
            {
                Revision = "2",
            }
        );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Fact]
    public async Task SameProviderIdCompletesSeparatelyForTwoTenants()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart first = await fixture.BeginAsync("tenant-a", "same");
        ExternalStart second = await fixture.BeginAsync("tenant-b", "same");

        using HttpResponseMessage firstResponse = await fixture.CompleteAsync(
            first
        );
        using HttpResponseMessage secondResponse = await fixture.CompleteAsync(
            second
        );

        Assert.Equal(HttpStatusCode.Redirect, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, secondResponse.StatusCode);
        Assert.Equal(
            ["tenant-a", "tenant-b"],
            fixture
                .Completion.Logins.Select(value =>
                    value.Intent.Provider.Key.TenantId
                )
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task DisabledProviderRejectsBeforeTokenExchange()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.Source.Remove(new("tenant-a", "same"));

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Fact]
    public async Task RevisionChangedDuringTokenExchangeFailsRuntimeFence()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.DuringToken = () =>
            fixture.Source.Set(
                fixture.Oidc("tenant-a", "same") with
                {
                    Revision = "2",
                }
            );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Fact]
    public async Task RevisionChangedInsideCompletionAdmissionFailsConsumerFence()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.DuringCompletionAuthorization = () =>
            fixture.Source.Set(
                fixture.Oidc("tenant-a", "same") with
                {
                    Revision = "2",
                }
            );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Fact]
    public async Task DisabledDuringTokenExchangeFailsConsumerFence()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.DuringToken = () =>
            fixture.Source.Remove(new("tenant-a", "same"));

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(1, fixture.TokenRequests);
    }

    [Fact]
    public async Task ReplayAndWrongBrowserBindingNeverCompleteLogin()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        using HttpResponseMessage first = await fixture.CompleteAsync(start);
        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);

        using HttpResponseMessage replay = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Fact]
    public async Task WrongBrowserBindingAndDuplicateStateFailBeforeTokenExchange()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        ExternalCallback callback = await fixture.AuthorizeAsync(start);

        using HttpResponseMessage wrongCookie = await fixture.CallbackAsync(
            callback,
            "__Host-foundation.external.invalid=other"
        );
        using HttpResponseMessage duplicate = await fixture.CallbackAsync(
            callback,
            start.Cookies,
            duplicateState: true
        );

        Assert.Equal(HttpStatusCode.Unauthorized, wrongCookie.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, duplicate.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Theory]
    [InlineData("signature")]
    [InlineData("nonce")]
    public async Task InvalidSignedOidcResponseNeverCompletes(string failure)
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.TokenFailure = failure;
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task OAuthUsesApprovedProfileReaderWithoutLocalAssurance()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "oauth");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        ValidatedExternalLogin login = Assert.Single(fixture.Completion.Logins);
        Assert.Equal(ExternalLoginProtocol.OAuth2, login.Identity.Protocol);
        Assert.Equal("oauth-subject", login.Identity.Subject);
        Assert.True(login.Identity.EmailVerified);
        Assert.Null(login.Identity.ProviderAuthenticatedAt);
        Assert.Equal("OAuth User", login.Identity.DisplayName);
        Assert.Null(login.Identity.EmailDomainOwnerVerified);
        Assert.Null(login.Identity.IsPrivateEmail);
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task TokenExchangeUsesBasicAuthenticationAndStableUserAgent(
        string provider
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", provider);

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("Basic ", fixture.LastTokenAuthorization);
        Assert.Equal(
            "Foundation-ExternalLogin/1.0",
            fixture.LastTokenUserAgent
        );
    }

    [Theory]
    [InlineData("same")]
    [InlineData("oauth")]
    public async Task TokenExchangeAlsoSupportsExplicitSecretPost(
        string provider
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(
                ExternalClientAuthentication.ClientSecretPost
            );
        ExternalStart start = await fixture.BeginAsync("tenant-a", provider);

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Null(fixture.LastTokenAuthorization);
    }

    [Fact]
    public async Task OidcFormPostCallbackCompletesOnlyWithExpectedFormShape()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(oidcFormPost: true);
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Single(fixture.Completion.Logins);
    }

    [Theory]
    [InlineData("")]
    [InlineData("old-auth-time")]
    public async Task OidcReauthenticationRequiresFreshSignedAuthTime(
        string failure
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(oidcReauthentication: true);
        bool fresh = failure.Length == 0;
        fixture.TokenFailure = fresh ? "" : failure;
        ExternalStart start = await fixture.BeginReauthenticationStartAsync(
            "tenant-a",
            "same"
        );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(
            fresh ? HttpStatusCode.Redirect : HttpStatusCode.Forbidden,
            response.StatusCode
        );
        Assert.Equal(fresh ? 1 : 0, fixture.Completion.Logins.Count);
    }

    [Fact]
    public async Task OidcReauthenticationRejectsMissingSignedAuthTime()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync(oidcReauthentication: true);
        fixture.TokenFailure = "missing-auth-time";
        ExternalStart start = await fixture.BeginReauthenticationStartAsync(
            "tenant-a",
            "same"
        );

        using HttpResponseMessage response = await fixture.CompleteAsync(start);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task OAuthReauthenticationCannotBeRequestedFromGenericFlow()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();

        HttpResponseMessage response = await fixture.BeginReauthenticationAsync(
            "tenant-a",
            "oauth"
        );

        using (response)
        {
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        }
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Fact]
    public async Task CallbackRejectsTokenBearingParametersBeforeResolution()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();

        using HttpResponseMessage response = await fixture.Browser.GetAsync(
            "/auth/external/callback?state=not-a-state&access_token=canary"
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task DiscoveryCannotChangeIssuerOrTokenDestination(
        bool issuerMismatch,
        bool tokenOriginMismatch
    )
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.DiscoveryIssuerMismatch = issuerMismatch;
        fixture.DiscoveryTokenOriginMismatch = tokenOriginMismatch;
        using HttpResponseMessage response = await fixture.BeginRequestAsync(
            "tenant-a",
            "same"
        );

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(fixture.Completion.Logins);
        Assert.Equal(0, fixture.TokenRequests);
    }

    [Fact]
    public async Task CompletionRejectionDoesNotExposeProviderCanary()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        fixture.TokenErrorWithCanary = true;
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");

        using HttpResponseMessage response = await fixture.CompleteAsync(start);
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("external-token-body-canary", body);
        Assert.DoesNotContain("runtime-secret-canary", body);
        Assert.DoesNotContain(fixture.Logs, line =>
            line.Contains(
                "external-token-body-canary",
                StringComparison.Ordinal
            )
        );
        Assert.Empty(fixture.Completion.Logins);
    }

    [Fact]
    public async Task ProductAtomicAdmissionRejectionNeverCreatesCompletion()
    {
        await using ExternalRuntimeFixture fixture =
            await ExternalRuntimeFixture.StartAsync();
        ExternalStart start = await fixture.BeginAsync("tenant-a", "same");
        fixture.Completion.Reject = true;

        using HttpResponseMessage response = await fixture.CompleteAsync(start);
        string body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.DoesNotContain("product-private-canary", body);
        Assert.Empty(fixture.Completion.Logins);
    }
}
