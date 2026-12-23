using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Integrations.Tests;

public sealed class CredentialTests
{
    [Theory]
    [InlineData("192.0.2.0/24", "192.0.2.22", true)]
    [InlineData("192.0.2.0/24", "192.0.3.22", false)]
    [InlineData("192.0.2.1", "::ffff:192.0.2.1", true)]
    [InlineData("2001:db8::/32", "2001:db8:12::1", true)]
    [InlineData("2001:db8::/32", "2001:db9::1", false)]
    [InlineData("::/0", "192.0.2.1", false)]
    public void NetworksUseAddressFamiliesAndCidr(
        string cidr,
        string ip,
        bool allowed
    ) =>
        Assert.Equal(
            allowed,
            CredentialNetworks.Allows(
                new(CredentialNetworkMode.AllowList, [cidr]),
                IPAddress.Parse(ip)
            )
        );

    [Theory]
    [InlineData("0.0.0.0/33")]
    [InlineData("192.0.2.2/24")]
    [InlineData("fe80::1%3")]
    [InlineData("::ffff:192.0.2.0/120")]
    [InlineData("*")]
    public void InvalidNetworksDoNotBecomeUnrestricted(string cidr) =>
        Assert.Throws<CredentialException>(() =>
            CredentialNetworks.Validate(
                new(CredentialNetworkMode.AllowList, [cidr])
            )
        );

    [Fact]
    public void APolicyHoldsAtMostSixtyFourNetworks()
    {
        CredentialNetworks.Validate(
            new(
                CredentialNetworkMode.AllowList,
                [.. Enumerable.Repeat("192.0.2.1", 64)]
            )
        );
        Assert.Equal(
            "Credentials.InvalidNetworkPolicy",
            Assert
                .Throws<CredentialException>(() =>
                    CredentialNetworks.Validate(
                        new(
                            CredentialNetworkMode.AllowList,
                            [.. Enumerable.Repeat("192.0.2.1", 65)]
                        )
                    )
                )
                .Code
        );
    }

    // The prefix length may carry leading zeros, so a valid network reaches
    // any length.
    [Fact]
    public void ANetworkIsAtMostSixtyFourCharacters()
    {
        string longest = "0:0:0:0:0:0:0:1/" + "128".PadLeft(48, '0');
        Assert.Equal(64, longest.Length);
        Assert.True(
            CredentialNetworks.Allows(
                new(CredentialNetworkMode.AllowList, [longest]),
                IPAddress.IPv6Loopback
            )
        );
        Assert.Equal(
            "Credentials.InvalidNetworkPolicy",
            Assert
                .Throws<CredentialException>(() =>
                    CredentialNetworks.Validate(
                        new(
                            CredentialNetworkMode.AllowList,
                            ["0:0:0:0:0:0:0:1/" + "128".PadLeft(49, '0')]
                        )
                    )
                )
                .Code
        );
    }

    [Fact]
    public void AnUnrestrictedPolicyWithNetworksIsRefusedBeforeItAllows()
    {
        CredentialNetworkPolicy policy = new(
            CredentialNetworkMode.Unrestricted,
            ["192.0.2.0/24"]
        );
        Assert.Equal(
            "Credentials.InvalidNetworkPolicy",
            Assert
                .Throws<CredentialException>(() =>
                    CredentialNetworks.Validate(policy)
                )
                .Code
        );
        Assert.Equal(
            "Credentials.InvalidNetworkPolicy",
            Assert
                .Throws<CredentialException>(() =>
                    CredentialNetworks.Allows(
                        policy,
                        IPAddress.Parse("192.0.2.1")
                    )
                )
                .Code
        );
    }

    [Fact]
    public void EmptyAllowListAndMissingAddressDeny()
    {
        Assert.False(
            CredentialNetworks.Allows(
                new(CredentialNetworkMode.AllowList, []),
                IPAddress.Loopback
            )
        );
        Assert.False(
            CredentialNetworks.Allows(
                new(CredentialNetworkMode.Unrestricted, []),
                null
            )
        );
    }

    [Fact]
    public async Task PersonalTokenUsesLiveUserRightsVersionAndAudience()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.PersonalAccessToken
        );
        CredentialRecord stored = f.Records[issued.Id];
        Assert.DoesNotContain(
            issued.Secret,
            JsonSerializer.Serialize(stored),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            issued.Secret,
            issued.ToString(),
            StringComparison.Ordinal
        );
        Assert.Equal(64, stored.SecretHash.Length);
        Assert.Equal(
            CredentialOwnerKind.User,
            (await f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip))
                .Owner
                .Kind
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(issued.Secret, "other", f.Ip)
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(issued.Secret + "x", "api", f.Ip)
        );
        f.Admission = new(1, []);
        Assert.Empty(
            (
                await f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
            ).Scopes
        );
        f.Admission = new(2, ["read"]);
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
        );
        f.Admission = null;
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
        );
    }

    [Fact]
    public async Task MachineSecretOnlyExchangesAndAccessRechecksParentNetworkRevocationAndOwner()
    {
        var f = new Fixture();
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(client.Secret, "api", f.Ip)
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.ExchangeAsync(
                client.Id,
                client.Secret,
                "api",
                ["write"],
                f.Ip
            )
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.ExchangeAsync(
                "wrong",
                client.Secret,
                "api",
                ["read"],
                f.Ip
            )
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.ExchangeAsync(
                client.Id,
                client.Secret,
                "api",
                ["read"],
                IPAddress.Loopback
            )
        );
        MachineAccessGrant access = await f.Service.ExchangeAsync(
            client.Id,
            client.Secret,
            "api",
            ["read"],
            f.Ip
        );
        Assert.Equal(
            CredentialOwnerKind.Workload,
            (await f.Service.AuthenticateAsync(access.AccessToken, "api", f.Ip))
                .Owner
                .Kind
        );
        f.Records[client.Id] = f.Records[client.Id] with
        {
            Network = new(CredentialNetworkMode.AllowList, []),
        };
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(access.AccessToken, "api", f.Ip)
        );
        f.Records[client.Id] = f.Records[client.Id] with
        {
            Network = new(CredentialNetworkMode.Unrestricted, []),
        };
        f.Admission = null;
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(access.AccessToken, "api", f.Ip)
        );
        f.Admission = new(1, ["read"]);
        await f.Service.RevokeAsync(f.Actor, client.Id);
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(access.AccessToken, "api", f.Ip)
        );
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.ExchangeAsync(
                client.Id,
                client.Secret,
                "api",
                ["read"],
                f.Ip
            )
        );
    }

    [Fact]
    public async Task ExpiryAndCreationAuthorityAreEnforced()
    {
        var f = new Fixture();
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        MachineAccessGrant access = await f.Service.ExchangeAsync(
            client.Id,
            client.Secret,
            "api",
            ["read"],
            f.Ip
        );
        f.Now = access.ExpiresAt;
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.Service.AuthenticateAsync(access.AccessToken, "api", f.Ip)
        );
        f.CreationAllowed = false;
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(CredentialKind.PersonalAccessToken)
        );
        f.CreationAllowed = true;
        f.CommitAllowed = false;
        await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(CredentialKind.PersonalAccessToken)
        );
        Assert.Single(f.Records);
    }

    [Fact]
    public async Task HttpBasicExchangeBearerScopeAndAuthenticatedForwardingWorkEndToEnd()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Add("X-Bff-Secret", new string('s', 32));
        client.DefaultRequestHeaders.Add("X-Bff-Client-IP", f.Ip.ToString());
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Basic",
                Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(issued.Id + ":" + issued.Secret)
                )
            );
        using HttpResponseMessage response = await PostAsync(
            client,
            "/oauth/token",
            Form(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "read",
                }
            )
        );
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl!.NoStore);
        JsonElement body =
            await response.Content.ReadFromJsonAsync<JsonElement>();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Bearer",
                body.GetProperty("access_token").GetString()
            );
        Assert.Equal(
            HttpStatusCode.OK,
            (await client.GetAsync("/private")).StatusCode
        );
        client.DefaultRequestHeaders.Remove("X-Bff-Secret");
        client.DefaultRequestHeaders.Add("X-Forwarded-For", f.Ip.ToString());
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await client.GetAsync("/private")).StatusCode
        );
        client.DefaultRequestHeaders.Remove("X-Bff-Client-IP");
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await client.GetAsync("/private")).StatusCode
        );
    }

    [Fact]
    public async Task HttpRejectsCleartextDuplicateCredentialsQuerySecretsAndForgedProof()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Add("X-Bff-Secret", new string('x', 32));
        client.DefaultRequestHeaders.Add("X-Bff-Client-IP", f.Ip.ToString());
        KeyValuePair<string, string>[] form =
        [
            new("grant_type", "client_credentials"),
            new("scope", "read"),
            new("client_id", issued.Id),
            new("client_secret", issued.Secret),
        ];
        using HttpResponseMessage denied = await PostAsync(
            client,
            "/oauth/token",
            Form(form)
        );
        Assert.Equal(HttpStatusCode.Unauthorized, denied.StatusCode);
        Assert.DoesNotContain(
            issued.Secret,
            await denied.Content.ReadAsStringAsync(),
            StringComparison.Ordinal
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (
                await PostAsync(client, "/oauth/token?secret=x", Form(form))
            ).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (
                await PostAsync(
                    client,
                    "/oauth/token",
                    Form([.. form, new("scope", "write")])
                )
            ).StatusCode
        );

        Assert.Equal(
            HttpStatusCode.BadRequest,
            (
                await PostAsync(
                    client,
                    "http://localhost/oauth/token",
                    Form(form)
                )
            ).StatusCode
        );
    }

    // Each header would carry the valid secret if it were read: a form
    // client_id next to it, a scheme other than Basic and no separator.
    [Theory]
    [InlineData("form", HttpStatusCode.Unauthorized)]
    [InlineData("scheme", HttpStatusCode.Unauthorized)]
    [InlineData("separator", HttpStatusCode.Unauthorized)]
    [InlineData("valid", HttpStatusCode.OK)]
    public async Task HttpBasicRefusesMixedOtherSchemeAndUnseparatedCredentials(
        string kind,
        HttpStatusCode expected
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Add("X-Bff-Secret", new string('s', 32));
        client.DefaultRequestHeaders.Add("X-Bff-Client-IP", f.Ip.ToString());
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                kind == "scheme" ? "Basicx" : "Basic",
                Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(
                        issued.Id
                            + (kind == "separator" ? "" : ":")
                            + issued.Secret
                    )
                )
            );
        KeyValuePair<string, string>[] form =
        [
            new("grant_type", "client_credentials"),
            new("scope", "read"),
        ];

        using HttpResponseMessage response = await PostAsync(
            client,
            "/oauth/token",
            kind == "form" ? [.. form, new("client_id", issued.Id)] : form
        );

        Assert.Equal(expected, response.StatusCode);
        if (expected == HttpStatusCode.Unauthorized)
        {
            Assert.Equal(
                "invalid_client",
                (await response.Content.ReadFromJsonAsync<JsonElement>())
                    .GetProperty("error")
                    .GetString()
            );
        }
    }

    [Fact]
    public void TheAudienceIsBoundedInclusively()
    {
        Assert.True(AudienceAccepted(new string('a', 128)));
        Assert.False(AudienceAccepted(new string('a', 129)));
    }

    // Each form value stays under its own limit; only the total varies.
    [Theory]
    [InlineData(8192, "unsupported_grant_type")]
    [InlineData(8193, "invalid_request")]
    public async Task AnExchangeBodyIsReadUpToEightKilobytes(
        int length,
        string error
    )
    {
        var f = new Fixture();
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = BffClient(app, f);
        string value = new('x', 2037);
        string body =
            "grant_type="
            + value
            + "&scope="
            + value
            + "&client_id="
            + value
            + "&client_secret="
            + value
            + new string('x', length - 8192);
        using var content = new StringContent(
            body,
            Encoding.ASCII,
            "application/x-www-form-urlencoded"
        );

        using HttpResponseMessage response = await client.PostAsync(
            "/oauth/token",
            content
        );

        Assert.Equal(length, body.Length);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(
            error,
            (await response.Content.ReadFromJsonAsync<JsonElement>())
                .GetProperty("error")
                .GetString()
        );
    }

    // Base64 skips whitespace, so spaces pad the header to an exact length.
    [Theory]
    [InlineData(1024, HttpStatusCode.OK)]
    [InlineData(1025, HttpStatusCode.Unauthorized)]
    public async Task HttpBasicIsReadUpToAKilobyte(
        int length,
        HttpStatusCode expected
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = BffClient(app, f);
        string encoded = Convert.ToBase64String(
            Encoding.UTF8.GetBytes(issued.Id + ":" + issued.Secret)
        );
        string header =
            "Basic "
            + encoded[..4]
            + new string(' ', length - 6 - encoded.Length)
            + encoded[4..];
        using var request = new HttpRequestMessage(
            HttpMethod.Post,
            "/oauth/token"
        )
        {
            Content = new FormUrlEncodedContent([
                new KeyValuePair<string, string>(
                    "grant_type",
                    "client_credentials"
                ),
                new("scope", "read"),
            ]),
        };
        Assert.True(
            request.Headers.TryAddWithoutValidation("Authorization", header)
        );

        using HttpResponseMessage response = await client.SendAsync(request);

        Assert.Equal(length, header.Length);
        Assert.Equal(expected, response.StatusCode);
    }

    // A one-character client_id is read and checked against the secret's
    // credential; an empty one is refused before any lookup.
    [Theory]
    [InlineData("a", 1)]
    [InlineData("", 0)]
    public async Task HttpBasicReadsAClientIdOfOneCharacter(
        string clientId,
        int lookups
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = BffClient(app, f);
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue(
                "Basic",
                Convert.ToBase64String(
                    Encoding.UTF8.GetBytes(clientId + ":" + issued.Secret)
                )
            );
        int before = f.Lookups;

        using HttpResponseMessage response = await PostAsync(
            client,
            "/oauth/token",
            Form(
                new Dictionary<string, string>
                {
                    ["grant_type"] = "client_credentials",
                    ["scope"] = "read",
                }
            )
        );

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal(lookups, f.Lookups - before);
    }

    [Theory]
    [InlineData(256, HttpStatusCode.OK)]
    [InlineData(257, HttpStatusCode.Unauthorized)]
    public async Task ABearerTokenIsReadUpToTwoHundredFiftySixCharacters(
        int length,
        HttpStatusCode expected
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        await f.Service.ExchangeAsync(
            issued.Id,
            issued.Secret,
            "api",
            ["read"],
            f.Ip
        );
        string token = "fmat_" + new string('t', length - 5);
        MachineAccessRecord access = Assert.Single(f.Access.Values);
        f.Access[AuthenticationRules.Hash(token)] = access with
        {
            TokenHash = AuthenticationRules.Hash(token),
        };
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.AuthenticatedBff
        );
        using HttpClient client = BffClient(app, f);
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", token);

        using HttpResponseMessage response = await client.GetAsync("/private");

        Assert.Equal(expected, response.StatusCode);
    }

    [Theory]
    [InlineData(false, HttpStatusCode.OK)]
    [InlineData(true, HttpStatusCode.Unauthorized)]
    public async Task DirectSocketModeRequiresAnUnforwardedPipeline(
        bool forwarding,
        HttpStatusCode expected
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.PersonalAccessToken
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.DirectSocket,
            forwarding
        );
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", issued.Secret);
        using HttpResponseMessage response = await client.GetAsync("/private");
        Assert.Equal(expected, response.StatusCode);
    }

    // A credential keeps its own network policy: the access check of each
    // request belongs to the session scheme.
    [Fact]
    public async Task TheAccessCheckOfEachRequestLeavesACredentialAlone()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(
            CredentialKind.PersonalAccessToken
        );
        await using WebApplication app = await HostAsync(
            f,
            CredentialClientIpSource.DirectSocket,
            forwarding: false,
            services =>
            {
                services.AddSingleton<IAccessPolicyStore, NoAccessStore>();
                services.AddTasselliAccess(options =>
                {
                    options.AddressSource = ClientAddressSource.SocketPeer;
                    options.EvaluateEveryRequest = true;
                    options.HostRules =
                    [
                        new AccessRule(
                            "nobody",
                            AccessPoint.Refresh,
                            AccessOutcome.Deny
                        ),
                    ];
                });
            }
        );
        using HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", issued.Secret);

        using HttpResponseMessage response = await client.GetAsync("/private");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    private static bool AudienceAccepted(string audience)
    {
        var services = new ServiceCollection();
        services
            .AddAuthentication()
            .AddTasselliCredentialBearer(options =>
                options.Audience = audience
            );
        using ServiceProvider provider = services.BuildServiceProvider();
        try
        {
            _ = provider
                .GetRequiredService<IOptionsMonitor<CredentialHttpOptions>>()
                .Get(CredentialHttpDefaults.Scheme);
            return true;
        }
        catch (OptionsValidationException)
        {
            return false;
        }
    }

    private static HttpClient BffClient(WebApplication app, Fixture f)
    {
        HttpClient client = app.GetTestClient();
        client.BaseAddress = new Uri("https://localhost");
        client.DefaultRequestHeaders.Add("X-Bff-Secret", new string('s', 32));
        client.DefaultRequestHeaders.Add("X-Bff-Client-IP", f.Ip.ToString());
        return client;
    }

    private static KeyValuePair<string, string>[] Form(
        IEnumerable<KeyValuePair<string, string>> values
    ) => [.. values];

    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient client,
        string path,
        IEnumerable<KeyValuePair<string, string>> values
    )
    {
        using var content = new FormUrlEncodedContent(values);
        return await client.PostAsync(path, content);
    }

    private static async Task<WebApplication> HostAsync(
        Fixture f,
        CredentialClientIpSource source,
        bool forwarding = true,
        Action<IServiceCollection>? services = null
    )
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddSingleton<TimeProvider>(f);
        builder.Services.AddSingleton<ICredentialStore>(f);
        builder.Services.AddSingleton<ICredentialAuthority>(f);
        builder.Services.AddTasselliCredentials();
        builder
            .Services.AddAuthentication(CredentialHttpDefaults.Scheme)
            .AddTasselliCredentialBearer(options =>
            {
                options.Audience = "api";
                options.ClientIpSource = source;
            });
        builder
            .Services.AddAuthorizationBuilder()
            .AddPolicy("read", policy =>
                policy
                    .AddAuthenticationSchemes(CredentialHttpDefaults.Scheme)
                    .RequireClaim("scope", "read")
            );
        builder.Services.AddRateLimiter(options =>
            options.AddPolicy("TasselliCredentials", _ =>
                RateLimitPartition.GetNoLimiter("test")
            )
        );
        services?.Invoke(builder.Services);
        WebApplication app = builder.Build();
        app.Use(
            (context, next) =>
            {
                // Also allowed by the credential: fallback to this proxy IP would be a bypass.
                context.Connection.RemoteIpAddress = f.Ip;
                return next(context);
            }
        );
        app.UseBffClientIp(
            new BffClientIpOptions
            {
                TrustBffClientIpHeader = forwarding,
                BffClientIpSecret = new string('s', 32),
            }
        );
        app.UseRateLimiter();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapTasselliClientCredentials();
        app.MapGet("/private", () => "ok").RequireAuthorization("read");
        await app.StartAsync();
        return app;
    }

    private sealed class Fixture
        : TimeProvider,
            ICredentialAuthority,
            ICredentialStore
    {
        public ConcurrentDictionary<string, CredentialRecord> Records { get; } =
            new(StringComparer.Ordinal);
        public ConcurrentDictionary<
            string,
            MachineAccessRecord
        > Access { get; } = new(StringComparer.Ordinal);
        public DateTimeOffset Now { get; set; } = DateTimeOffset.UtcNow;
        public IPAddress Ip { get; } = IPAddress.Parse("192.0.2.17");
        public CredentialActor Actor { get; } =
            new("test", "admin", Guid.NewGuid());
        public CredentialAdmission? Admission { get; set; } = new(1, ["read"]);
        public bool CreationAllowed { get; set; } = true;
        public bool CommitAllowed { get; set; } = true;
        public int Lookups { get; private set; }
        public CredentialService Service =>
            new(this, this, this, Options.Create(new CredentialOptions()));

        public override DateTimeOffset GetUtcNow() => Now;

        public Task<IssuedCredential> IssueAsync(CredentialKind kind) =>
            Service.IssueAsync(
                Actor,
                new(
                    kind,
                    new(
                        kind == CredentialKind.PersonalAccessToken
                            ? CredentialOwnerKind.User
                            : CredentialOwnerKind.Workload,
                        "test",
                        "owner"
                    ),
                    "integration",
                    "api",
                    ["read"],
                    Now.AddDays(1),
                    new(CredentialNetworkMode.AllowList, ["192.0.2.0/24"])
                )
            );

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult(CreationAllowed ? Admission : null);

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult(Admission);

        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(CommitAllowed && Records.TryAdd(record.Id, record));

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        )
        {
            Lookups++;
            return Task.FromResult(Records.GetValueOrDefault(id));
        }

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                CommitAllowed && Access.TryAdd(access.TokenHash, access)
            );

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult(Access.GetValueOrDefault(hash));

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            Records[id] = Records[id] with { RevokedAt = now };
            return Task.FromResult(true);
        }
    }
}
