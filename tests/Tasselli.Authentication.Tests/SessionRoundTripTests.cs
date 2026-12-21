using System.Collections.Immutable;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements a request with a session costs, from the container a host
// builds: the account store and the session store are two instances there.
public sealed class SessionRoundTripTests
{
    [Theory]
    [InlineData(SessionProfile.Browser)]
    [InlineData(SessionProfile.Native)]
    public async Task AnAuthenticatedRequestReadsTheStoreOnce(
        SessionProfile profile
    )
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync(profile);

        h.Commands.Clear();
        SessionIdentity identity = await h.AuthenticateAsync(grant);

        Assert.Equal(h.Subject, identity.Session.Authentication.Subject);
        Assert.True(h.Commands.Count == 1, h.Commands.ToString());
    }

    // What the session query read is what the summary read would answer, so
    // each change shows on the next request.
    [Fact]
    public async Task EachChangeTakesEffectOnTheNextRequest()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();
        Assert.Null((await h.AuthenticateAsync(grant)).Session.Restriction);

        // The policy now asks for a factor the subject has not got.
        h.Mfa.Required = true;
        Assert.Equal(
            SessionRestrictionKind.SetupRequired,
            (await h.AuthenticateAsync(grant)).Session.Restriction?.Kind
        );
        await h.EnrollAsync();
        Assert.Null((await h.AuthenticateAsync(grant)).Session.Restriction);

        // A block: the product denies the principal.
        AuthenticationPrincipalFacts? facts = h.Facts.Principals[h.Subject];
        h.Facts.Principals[h.Subject] = null;
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() => h.AuthenticateAsync(grant))
        );
        h.Facts.Principals[h.Subject] = facts;
        await h.AuthenticateAsync(grant);

        // A revocation.
        using (IServiceScope scope = h.Base.NewScope())
        {
            await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .InvalidateSubjectAsync(h.Subject, Guid.NewGuid());
        }
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() => h.AuthenticateAsync(grant))
        );
    }

    // Two authentications in one scope: the second does not reuse what the
    // first read.
    [Fact]
    public async Task ASecondReadInTheSameScopeSeesAChangeBetweenThem()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();
        h.Mfa.Required = true;
        using IServiceScope scope = h.Base.NewScope();
        InteractiveSessionService sessions =
            scope.ServiceProvider.GetRequiredService<InteractiveSessionService>();
        Assert.NotNull(
            (await sessions.AuthenticateAsync(grant.AccessToken, Client(grant)))
                .Session
                .Restriction
        );
        await h.EnrollAsync();
        Assert.Null(
            (await sessions.AuthenticateAsync(grant.AccessToken, Client(grant)))
                .Session
                .Restriction
        );
    }

    // The lift authenticates and then resolves the principal again. A factor
    // committed between the session read and that second resolution lifts the
    // restriction, so the second one read the store.
    [Fact]
    public async Task ALiftReadsTheFactorsAgain()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        h.Mfa.Required = true;
        SessionGrant grant = await h.LoginAsync();
        Assert.Equal(
            SessionRestrictionKind.SetupRequired,
            grant.Session.Restriction?.Kind
        );
        using IServiceScope scope = h.Base.NewScope();
        // The product facts are read after the session, once per scope.
        h.Reading = h.EnrollAsync;

        Assert.True(
            await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .LiftRepairedRestrictionAsync(
                    grant.AccessToken,
                    Client(grant),
                    default
                )
        );
        Assert.Null(h.Reading);
    }

    [Fact]
    public async Task ARowWithoutASummaryIsDecodedAsBefore()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        await h.EnrollAsync();
        h.Base.Authority.LoginAssurance = AuthenticationAssurance.Primary;
        SessionGrant grant = await h.LoginAsync(
            assurance: AuthenticationAssurance.MultiFactor
        );
        h.Mfa.Required = true;
        await using (PasswordContext context = h.Base.Factory.CreateDbContext())
        {
            await context
                .Set<AuthenticationAccountRecord>()
                .ExecuteUpdateAsync(update =>
                    update
                        .SetProperty(row => row.HasTotp, (bool?)null)
                        .SetProperty(row => row.PasskeyCount, (int?)null)
                );
        }

        h.Commands.Clear();
        SessionIdentity identity = await h.AuthenticateAsync(grant);

        // The factor is seen, so nothing asks for a setup.
        Assert.Null(identity.Session.Restriction);
        Assert.True(h.Commands.Count == 3, h.Commands.ToString());
    }

    // Only the subject the summary was read for, and only an evaluator over
    // the same database, take it.
    [Fact]
    public async Task ASummaryOfAnotherSubjectOrStoreIsNotUsed()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        await h.EnrollAsync();
        using IServiceScope scope = h.Base.NewScope();
        AuthenticationPolicyEvaluator evaluator =
            scope.ServiceProvider.GetRequiredService<AuthenticationPolicyEvaluator>();
        var none = new AuthenticationFactorSummary(
            h.Subject.UserId,
            false,
            0,
            false,
            0
        );
        var source = (IAccountSource)
            scope.ServiceProvider.GetRequiredService<IStrongAuthenticationStore>();
        var other = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-2")
        );

        Assert.False(
            (
                await ReadAsync(new(h.Subject, none, source.AccountSource))
            ).HasTotp
        );
        Assert.True(
            (await ReadAsync(new(other, none, source.AccountSource))).HasTotp
        );
        Assert.True(
            (await ReadAsync(new(h.Subject, none, new object()))).HasTotp
        );

        Task<AuthenticationFactorState> ReadAsync(FactorSeed seed) =>
            evaluator.FactorsAsync(h.Subject, default, fresh: true, seed: seed);
    }

    // The session read, then under the lock the account row and one query
    // for the token and its session.
    [Fact]
    public async Task ARefreshReadsTheSessionTheAccountAndTheTokenOnce()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();

        h.Commands.Clear();
        SessionGrant next = await h.RefreshAsync(grant);

        Assert.True(h.Commands.Of("SELECT", "") == 3, h.Commands.ToString());
        Assert.Equal(1, h.Commands.Of("UPDATE", "authentication_accounts"));
        await h.AuthenticateAsync(next);
    }

    // The subject the caller names only picks the row to lock: a token of
    // another account is refused under it, and nothing rotates.
    [Fact]
    public async Task ARefreshRefusesATokenOfAnotherAccountOrOneThatIsGone()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();
        var other = new AuthenticationSubject(
            "cloud",
            TestUserIds.Of("user-2")
        );
        await h.EnrollAsync(other);
        ISessionShortcuts store = h.Base.Store;

        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                store.RefreshSessionAsync(h.Rotation(grant), other, default)
            )
        );
        await using (PasswordContext context = h.Base.Factory.CreateDbContext())
        {
            Assert.False(
                await context
                    .Set<InteractiveSessionTokenRecord>()
                    .AnyAsync(row => row.UsedUtcTicks != null)
            );
            // Pruned after the caller read the session.
            await context
                .Set<InteractiveSessionTokenRecord>()
                .ExecuteDeleteAsync();
        }
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() =>
                store.RefreshSessionAsync(h.Rotation(grant), h.Subject, default)
            )
        );
    }

    // The session to end is the one the store holds: one read of it, and its
    // end and the audit row in the same save.
    [Fact]
    public async Task ALogoutEndsTheSessionItAlreadyHolds()
    {
        await using var h = new Harness();
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();
        SessionGrant other = await h.LoginAsync();

        h.Commands.Clear();
        using (IServiceScope scope = h.Base.NewScope())
        {
            await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .LogoutAsync(grant.RefreshToken, Client(grant));
        }

        // The refresh token's session, the account, the session.
        Assert.True(h.Commands.Of("SELECT", "") == 3, h.Commands.ToString());
        Assert.Equal(1, h.Commands.Of("UPDATE", "interactive_sessions"));
        Assert.Equal(
            "Authentication.InvalidSession",
            await CodeAsync(() => h.AuthenticateAsync(grant))
        );
        await h.AuthenticateAsync(other);
        await using PasswordContext context = h.Base.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionRevoked"
                )
        );
    }

    [Fact]
    public Task SqliteConcurrentRefreshesOfOneTokenRotateItOnce() =>
        ConcurrentRefreshesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentRefreshesOfOneTokenRotateItOnce() =>
        ConcurrentRefreshesAsync(postgres: true);

    // Different requests with one token: the account lock comes before the
    // read of the token, so one rotates and the others see it used.
    private static async Task ConcurrentRefreshesAsync(bool postgres)
    {
        await using var h = new Harness(postgres);
        await h.InitializeAsync();
        SessionGrant grant = await h.LoginAsync();

        string[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(_ =>
                    Task.Run(async () =>
                    {
                        try
                        {
                            await h.RefreshAsync(grant);
                            return "rotated";
                        }
                        catch (StrongAuthenticationException error)
                        {
                            return error.Code;
                        }
                    })
                )
        );

        Assert.Single(results, "rotated");
        Assert.Equal(
            7,
            results.Count(code => code == "Authentication.RefreshConflict")
        );
        await using PasswordContext context = h.Base.Factory.CreateDbContext();
        Assert.Equal(
            2,
            await context
                .Set<InteractiveSessionTokenRecord>()
                .CountAsync(row => row.Kind == 1)
        );
        Assert.Equal(
            1,
            await context
                .Set<AuthenticationAuditRecord>()
                .CountAsync(row =>
                    row.EventCode == "Authentication.SessionRefreshed"
                )
        );
    }

    private static SessionClient Client(SessionGrant grant) =>
        new(grant.Session.Profile, grant.Session.ClientId, grant.Binding);

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;

    private sealed class Harness : IAsyncDisposable
    {
        public Harness(bool postgres = false)
        {
            Facts.Principals[Subject] = new(Subject, []);
            Base = new(
                postgres,
                more: services =>
                {
                    services.AddSingleton<IAuthenticationFactsSource>(
                        new HookedFacts(this)
                    );
                    services.AddInteractiveSessions(options =>
                    {
                        options.Authority = "cloud";
                        options.ApplicationId = "test-product";
                    });
                    services.AddTasselliIdentityPolicy(options =>
                        options.Mfa = Mfa
                    );
                },
                interceptors: [Commands]
            );
        }

        public PasswordFixture Base { get; }
        public StoreCommands Commands { get; } = new();
        public IdentityFactsSource Facts { get; } = new();
        public TasselliMfaOptions Mfa { get; } = new();
        public AuthenticationSubject Subject { get; } =
            new("cloud", TestUserIds.Of("user-1"));

        // Runs once, inside the next read of the product facts.
        public Func<Task>? Reading { get; set; }

        public Task InitializeAsync() => Base.InitializeAsync();

        public async Task<SessionGrant> LoginAsync(
            SessionProfile profile = SessionProfile.Browser,
            AuthenticationAssurance assurance = AuthenticationAssurance.Primary
        )
        {
            var client = new SessionClient(
                profile,
                profile == SessionProfile.Browser ? "browser" : "ios",
                AuthenticationRules.Token()
            );
            Base.Authority.Actor = Base.Authority.Actor with
            {
                SessionBinding = client.Binding,
                Assurance = assurance,
            };
            using IServiceScope scope = Base.NewScope();
            AuthenticationTicket proof = await scope
                .ServiceProvider.GetRequiredService<StrongAuthenticationService>()
                .CompletePrimaryLoginAsync();
            return await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .LoginAsync(
                    Subject,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client
                );
        }

        public async Task<SessionIdentity> AuthenticateAsync(SessionGrant grant)
        {
            using IServiceScope scope = Base.NewScope();
            return await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .AuthenticateAsync(grant.AccessToken, Client(grant));
        }

        public async Task<SessionGrant> RefreshAsync(SessionGrant grant)
        {
            using IServiceScope scope = Base.NewScope();
            return await scope
                .ServiceProvider.GetRequiredService<InteractiveSessionService>()
                .RefreshAsync(
                    grant.RefreshToken,
                    InteractiveSessionService.NewRequestId(),
                    Client(grant)
                );
        }

        public SessionRefresh Rotation(SessionGrant grant) =>
            new(
                AuthenticationRules.Hash(grant.RefreshToken),
                AuthenticationRules.Hash(AuthenticationRules.Token()),
                "test-product",
                Client(grant),
                new(
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token(),
                    AuthenticationRules.Token()
                ),
                new(
                    AuthenticationAssurance.Primary,
                    StrongAuthenticationMethods.Primary,
                    TimeSpan.FromDays(30)
                ),
                Base.Clock.GetUtcNow(),
                TimeSpan.FromMinutes(5),
                TimeSpan.FromDays(14),
                TimeSpan.FromSeconds(30)
            );

        public Task EnrollAsync() => EnrollAsync(Subject);

        public async Task EnrollAsync(AuthenticationSubject subject)
        {
            AuthenticationAccount? read = await Base.Store.ReadAsync(
                subject,
                default
            );
            AuthenticationAccount account = read
                ?? AuthenticationRules.Empty(subject);
            Assert.True(
                await Base.Store.TryCommitAsync(
                    new(
                        account with
                        {
                            Totp = new(
                                "totp",
                                "Authenticator",
                                Totp.CreateSecret(),
                                0,
                                Base.Clock.GetUtcNow()
                            ),
                            CredentialVersion = account.CredentialVersion + 1,
                        },
                        read?.Version ?? -1,
                        null,
                        Base.Clock.GetUtcNow(),
                        1,
                        "Authentication.TotpEnrolled"
                    ),
                    default
                )
            );
        }

        public ValueTask DisposeAsync() => Base.DisposeAsync();
    }

    private sealed class HookedFacts(Harness h) : IAuthenticationFactsSource
    {
        public async Task<AuthenticationPrincipalFacts?> GetPrincipalAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            if (h.Reading is { } reading)
            {
                h.Reading = null;
                await reading();
            }
            return await h.Facts.GetPrincipalAsync(
                subject,
                applicationId,
                cancellationToken
            );
        }

        public Task<AuthenticationFacts?> GetAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        ) => h.Facts.GetAsync(subject, applicationId, cancellationToken);

        public Task<AuthenticationTenantFacts?> GetTenantAsync(
            AuthenticationSubject subject,
            string applicationId,
            string tenantId,
            CancellationToken cancellationToken
        ) =>
            h.Facts.GetTenantAsync(
                subject,
                applicationId,
                tenantId,
                cancellationToken
            );
    }
}
