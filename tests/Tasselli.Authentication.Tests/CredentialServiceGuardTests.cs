using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// Each refusal of the credential service on its own: the request reaches
// the guard under test and nothing after it would refuse it.
public sealed class CredentialServiceGuardTests
{
    [Fact]
    public async Task AnInvalidIssueRequestIsRefusedBeforeTheAuthorityIsAsked()
    {
        var f = new Fixture();
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(expiresAt: f.Now.AddMinutes(-1))
            );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
        Assert.Equal(0, f.CreationRequests);
        Assert.Empty(f.Records);
    }

    // The credential would outlive the impersonation. Ending one is allowed.
    [Theory]
    [InlineData(CredentialKind.PersonalAccessToken)]
    [InlineData(CredentialKind.MachineClientSecret)]
    public async Task AStaffMemberWhoImpersonatesIssuesNoCredential(
        CredentialKind kind
    )
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync(kind);
        int asked = f.CreationRequests;
        CredentialActor staff = f.Actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };

        StrongAuthenticationException refused =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Service.IssueAsync(staff, f.Request(kind))
            );

        Assert.Equal("Impersonation.ActorRefused", refused.Code);
        Assert.Equal(asked, f.CreationRequests);
        await f.Service.RevokeAsync(staff, issued.Id);
    }

    [Fact]
    public async Task AnInvalidNetworkPolicyIsRefusedAtIssue()
    {
        var f = new Fixture();
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(
                    network: new(CredentialNetworkMode.AllowList, ["*"])
                )
            );
        Assert.Equal("Credentials.InvalidNetworkPolicy", refused.Code);
        Assert.Equal(0, f.CreationRequests);
        Assert.Empty(f.Records);
    }

    [Fact]
    public async Task AScopeTheAuthorityDoesNotAdmitIsNotIssued()
    {
        var f = new Fixture();
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(scopes: ["read", "write"])
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
        Assert.Empty(f.Records);
    }

    [Fact]
    public async Task AnExchangeForAScopeTheOwnerLostIsRefused()
    {
        var f = new Fixture { Admission = new(1, ["read", "write"]) };
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret,
            ["read", "write"]
        );
        f.Admission = new(1, ["read"]);
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.ExchangeAsync(client, ["write"])
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
        Assert.Empty(f.Access);
        Assert.Equal<string>(
            ["read"],
            (await f.ExchangeAsync(client, ["read"])).Scopes
        );
    }

    [Fact]
    public async Task AnExchangeWhoseAccessTheStoreRejectsIsRefused()
    {
        var f = new Fixture();
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        f.AccessAllowed = false;
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.ExchangeAsync(client, ["read"])
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
        Assert.Empty(f.Access);
    }

    [Fact]
    public async Task ATokenLongerThanTheLimitIsRefusedEvenWhenTheStoreKnowsIt()
    {
        var f = new Fixture();
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        string longest = f.PlantAccess(client, 256);
        Assert.Equal(
            client.Id,
            (
                await f.Service.AuthenticateAsync(longest, "api", f.Ip)
            ).CredentialId
        );
        string tooLong = f.PlantAccess(client, 257);
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.Service.AuthenticateAsync(tooLong, "api", f.Ip)
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
    }

    [Fact]
    public async Task ARevocationTheStoreDoesNotPerformIsRefused()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync();
        f.RevokeAllowed = false;
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.Service.RevokeAsync(f.Actor, issued.Id)
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
        Assert.Null(f.Records[issued.Id].RevokedAt);
    }

    [Fact]
    public async Task TheConfiguredOptionsReachTheRegisteredService()
    {
        var f = new Fixture();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(f);
        services.AddSingleton<ICredentialStore>(f);
        services.AddSingleton<ICredentialAuthority>(f);
        services.AddTasselliCredentials(options =>
            options.MaximumLifetime = TimeSpan.FromDays(1)
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();
        CredentialService service =
            scope.ServiceProvider.GetRequiredService<CredentialService>();
        Assert.Equal(
            TimeSpan.FromDays(1),
            provider
                .GetRequiredService<IOptions<CredentialOptions>>()
                .Value.MaximumLifetime
        );
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                service.IssueAsync(
                    f.Actor,
                    f.Request(expiresAt: f.Now.AddDays(2))
                )
            );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
        Assert.NotNull(
            await service.IssueAsync(
                f.Actor,
                f.Request(expiresAt: f.Now.AddHours(12))
            )
        );
    }

    [Fact]
    public async Task AnAccessGrantEndsAtTheAccessLifetimeOrTheClientExpiryWhicheverIsFirst()
    {
        var f = new Fixture();
        IssuedCredential client = await f.IssueAsync(
            CredentialKind.MachineClientSecret
        );
        Assert.Equal(
            f.Now.AddMinutes(5),
            (await f.ExchangeAsync(client, ["read"])).ExpiresAt
        );
        IssuedCredential shortLived = await f.IssueAsync(
            CredentialKind.MachineClientSecret,
            expiresAt: f.Now.AddMinutes(2)
        );
        Assert.Equal(
            f.Now.AddMinutes(2),
            (await f.ExchangeAsync(shortLived, ["read"])).ExpiresAt
        );
    }

    [Fact]
    public async Task ACredentialIsValidFromItsCreationUntilJustBeforeItsExpiry()
    {
        var f = new Fixture();
        IssuedCredential issued = await f.IssueAsync();
        DateTimeOffset issuedAt = f.Now;
        f.Now = issuedAt.AddMinutes(1);
        Assert.Equal(
            issued.Id,
            (
                await f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
            ).CredentialId
        );
        f.Now = issued.ExpiresAt.AddTicks(-1);
        Assert.Equal(
            issued.Id,
            (
                await f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
            ).CredentialId
        );
        f.Now = issued.ExpiresAt;
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.Service.AuthenticateAsync(issued.Secret, "api", f.Ip)
            );
        Assert.Equal("Credentials.InvalidCredential", refused.Code);
    }

    [Fact]
    public async Task AnExpiryMustBeAfterNowAndAtMostTheMaximumLifetimeAway()
    {
        var f = new Fixture();
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(expiresAt: f.Now)
            );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
        Assert.NotNull(await f.IssueAsync(expiresAt: f.Now.AddTicks(1)));
        Assert.NotNull(await f.IssueAsync(expiresAt: f.Now.AddDays(366)));
        refused = await Assert.ThrowsAsync<CredentialException>(() =>
            f.IssueAsync(expiresAt: f.Now.AddDays(366).AddTicks(1))
        );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
    }

    [Fact]
    public async Task ARequestCarriesAtMostSixtyFourScopes()
    {
        ImmutableArray<string> scopes =
        [
            .. Enumerable.Range(0, 65).Select(index => "scope" + index),
        ];
        var f = new Fixture { Admission = new(1, scopes) };
        Assert.NotNull(await f.IssueAsync(scopes: scopes[..64]));
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.IssueAsync(scopes: scopes)
            );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
    }

    [Fact]
    public async Task ARequestTextIsBoundedInclusively()
    {
        var f = new Fixture();
        Assert.NotNull(
            await f.Service.IssueAsync(
                f.Actor,
                f.Request() with
                {
                    Name = new string('n', 128),
                }
            )
        );
        CredentialException refused =
            await Assert.ThrowsAsync<CredentialException>(() =>
                f.Service.IssueAsync(
                    f.Actor,
                    f.Request() with
                    {
                        Name = new string('n', 129),
                    }
                )
            );
        Assert.Equal("Credentials.InvalidInput", refused.Code);
    }

    [Fact]
    public void TheOptionBoundsAreInclusive()
    {
        Assert.True(
            OptionsAccepted(options => options.MaximumActivePerOwner = 1)
        );
        Assert.True(
            OptionsAccepted(options => options.MaximumActivePerOwner = 1000)
        );
        Assert.False(
            OptionsAccepted(options => options.MaximumActivePerOwner = 0)
        );
        Assert.False(
            OptionsAccepted(options => options.MaximumActivePerOwner = 1001)
        );
        Assert.True(
            OptionsAccepted(options =>
                options.MaximumLifetime = TimeSpan.FromTicks(1)
            )
        );
        Assert.True(
            OptionsAccepted(options =>
                options.MaximumLifetime = TimeSpan.FromDays(3660)
            )
        );
        Assert.False(
            OptionsAccepted(options => options.MaximumLifetime = TimeSpan.Zero)
        );
        Assert.False(
            OptionsAccepted(options =>
                options.MaximumLifetime = TimeSpan
                    .FromDays(3660)
                    .Add(TimeSpan.FromTicks(1))
            )
        );
        Assert.True(
            OptionsAccepted(options =>
                options.AccessLifetime = TimeSpan.FromTicks(1)
            )
        );
        Assert.True(
            OptionsAccepted(options =>
                options.AccessLifetime = TimeSpan.FromMinutes(15)
            )
        );
        Assert.False(
            OptionsAccepted(options => options.AccessLifetime = TimeSpan.Zero)
        );
        Assert.False(
            OptionsAccepted(options =>
                options.AccessLifetime = TimeSpan
                    .FromMinutes(15)
                    .Add(TimeSpan.FromTicks(1))
            )
        );
    }

    private static bool OptionsAccepted(Action<CredentialOptions> configure)
    {
        var services = new ServiceCollection();
        services.AddTasselliCredentials(configure);
        using ServiceProvider provider = services.BuildServiceProvider();
        try
        {
            _ = provider
                .GetRequiredService<IOptions<CredentialOptions>>()
                .Value;
            return true;
        }
        catch (OptionsValidationException)
        {
            return false;
        }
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
        public bool AccessAllowed { get; set; } = true;
        public bool RevokeAllowed { get; set; } = true;
        public int CreationRequests { get; private set; }
        public CredentialService Service =>
            new(this, this, this, Options.Create(new CredentialOptions()));

        public override DateTimeOffset GetUtcNow() => Now;

        public CredentialIssueRequest Request(
            CredentialKind kind = CredentialKind.PersonalAccessToken,
            ImmutableArray<string>? scopes = null,
            DateTimeOffset? expiresAt = null,
            CredentialNetworkPolicy? network = null
        ) =>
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
                scopes ?? ["read"],
                expiresAt ?? Now.AddDays(1),
                network
                    ?? new(CredentialNetworkMode.AllowList, ["192.0.2.0/24"])
            );

        public Task<IssuedCredential> IssueAsync(
            CredentialKind kind = CredentialKind.PersonalAccessToken,
            ImmutableArray<string>? scopes = null,
            DateTimeOffset? expiresAt = null,
            CredentialNetworkPolicy? network = null
        ) =>
            Service.IssueAsync(
                Actor,
                Request(kind, scopes, expiresAt, network)
            );

        public Task<MachineAccessGrant> ExchangeAsync(
            IssuedCredential client,
            ImmutableArray<string> scopes
        ) => Service.ExchangeAsync(client.Id, client.Secret, "api", scopes, Ip);

        // An access token of the given length the store knows for the client.
        public string PlantAccess(IssuedCredential client, int length)
        {
            string token = "fmat_" + new string('a', length - 5);
            Access[AuthenticationRules.Hash(token)] = new(
                AuthenticationRules.Hash(token),
                client.Id,
                ["read"],
                Now.AddMinutes(-1),
                Now.AddMinutes(5)
            );
            return token;
        }

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        )
        {
            CreationRequests++;
            return Task.FromResult(Admission);
        }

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
        ) => Task.FromResult(Records.TryAdd(record.Id, record));

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult(Records.GetValueOrDefault(id));

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                AccessAllowed && Access.TryAdd(access.TokenHash, access)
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
            if (!RevokeAllowed)
            {
                return Task.FromResult(false);
            }
            Records[id] = Records[id] with { RevokedAt = now };
            return Task.FromResult(true);
        }
    }
}
