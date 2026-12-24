using System.Net;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Integrations.Tests;

// The password row of the attempt seam (design 5.3, option A of 5.4): a
// decoy login, wrong or correct, takes the wrong-password branch and answers
// exactly as a wrong password for a real account.
public sealed class DecoyPasswordSeamTests
{
    private const string DecoyLogin = "decoy@example.com";
    private const string RealLogin = "real@example.com";
    private static readonly AuthenticationSubject Decoy = new(
        "cloud",
        TestUserIds.Of("user-2")
    );
    private static readonly AuthenticationSubject Real = new(
        "cloud",
        TestUserIds.Of("user-3")
    );

    [Fact]
    public async Task WrongAndCorrectDecoyPasswordsAnswerAsAWrongPassword()
    {
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(Decoy, DecoyLogin);
        var observer = new RecordingAttemptObserver();
        var hasher = new RehashingHasher();
        await using LoginHost host = await StartAsync(
            catalog,
            observer,
            hasher
        );
        string decoyHash = (
            await host.F.PasswordStore.ReadAsync(Decoy, default)
        )!.Hash;

        Login real = await LoginAsync(host, RealLogin, "not the password");
        Assert.Empty(observer.Attempts);
        Login wrong = await LoginAsync(host, DecoyLogin, "not the password");
        Login correct = await LoginAsync(
            host,
            DecoyLogin,
            PasswordFixture.Password
        );

        Assert.Equal(HttpStatusCode.BadRequest, real.Status);
        Assert.Equal(
            new Dictionary<string, int>
            {
                ["Authentication.PasswordRejected"] = 1,
            },
            real.Writes
        );
        foreach (Login login in new[] { wrong, correct })
        {
            Assert.Equal(real.Status, login.Status);
            Assert.Equal(real.Body, login.Body);
            Assert.Equal(real.Writes, login.Writes);
        }
        AuthenticationAttempt[] attempts = [.. observer.Attempts];
        Assert.Equal(2, attempts.Length);
        Assert.Equal(
            [
                AuthenticationAttemptOutcome.Rejected,
                AuthenticationAttemptOutcome.ProofVerified,
            ],
            attempts.Select(attempt => attempt.Outcome)
        );
        Assert.All(attempts, attempt =>
        {
            Assert.Equal(AuthenticationAttemptMethod.Password, attempt.Method);
            Assert.True(attempt.Decoy);
            Assert.Equal(entry.Id, attempt.DecoyEntryId);
            Assert.Equal(Decoy, attempt.Subject);
            Assert.NotNull(attempt.NetworkPartition);
            Assert.Null(attempt.ActorKey);
        });
        // The hasher asks for a rehash on every correct password; the decoy
        // branch returns before it.
        Assert.Equal(
            decoyHash,
            (await host.F.PasswordStore.ReadAsync(Decoy, default))!.Hash
        );
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        Assert.False(await context.Set<InteractiveSessionRecord>().AnyAsync());
        Assert.False(await context.Set<LoginContinuationRecord>().AnyAsync());
    }

    [Fact]
    public async Task ARealCorrectPasswordStillRehashesAndSignsIn()
    {
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(Decoy, DecoyLogin);
        var observer = new RecordingAttemptObserver();
        await using LoginHost host = await StartAsync(
            catalog,
            observer,
            new RehashingHasher()
        );

        Login real = await LoginAsync(
            host,
            RealLogin,
            PasswordFixture.Password
        );

        Assert.Equal(HttpStatusCode.OK, real.Status);
        Assert.Equal(1, real.Writes["Authentication.PasswordRehashed"]);
        Assert.Equal(1, real.Writes["Authentication.SessionCreated"]);
        Assert.Empty(observer.Attempts);
    }

    // The resolver does not know the decoy login: the seam matches the
    // login, and the answer is the one an unknown login gets.
    [Fact]
    public async Task ADecoyLoginTheResolverDoesNotKnowAnswersAsAnUnknownLogin()
    {
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            new("cloud", TestUserIds.Of("user-9")),
            "ghost@example.com"
        );
        var observer = new RecordingAttemptObserver();
        await using LoginHost host = await StartAsync(
            catalog,
            observer,
            new RehashingHasher()
        );

        Login unknown = await LoginAsync(
            host,
            "nobody@example.com",
            PasswordFixture.Password
        );
        Login decoy = await LoginAsync(
            host,
            " ghost@example.com ",
            PasswordFixture.Password
        );

        Assert.Equal(unknown.Status, decoy.Status);
        Assert.Equal(unknown.Body, decoy.Body);
        Assert.Equal(unknown.Writes, decoy.Writes);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(AuthenticationAttemptOutcome.Rejected, attempt.Outcome);
        Assert.Null(attempt.Subject);
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
    }

    // The public VerifyLoginAsync mints a proof on success; a decoy never
    // gets one.
    [Fact]
    public async Task TheMintingPathReturnsFailedWithoutAProofForADecoy()
    {
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            new("cloud", TestUserIds.Of("user-1")),
            "alice@example.com"
        );
        var observer = new RecordingAttemptObserver();
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<IDecoyCatalog>(catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(observer);
        });
        await f.InitializeAsync();
        await f.SeedAsync();
        Assert.True(f.Passwords.Decoys.Enabled);
        AuthenticationAccount before = await f.AccountAsync();

        PasswordLoginResult result = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.Failed, result.Status);
        Assert.Null(result.Proof);
        Assert.Null(result.Subject);
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.PasswordRejected")
        );
        AuthenticationAccount after = await f.AccountAsync();
        Assert.Equal(before.Version, after.Version);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        AuthenticationAttempt attempt = Assert.Single(observer.Attempts);
        Assert.Equal(
            AuthenticationAttemptOutcome.ProofVerified,
            attempt.Outcome
        );
        Assert.Equal(entry.Id, attempt.DecoyEntryId);
        Assert.Equal(PasswordFixture.Network, attempt.NetworkPartition);
    }

    // The resolver maps another login to the decoy subject: the subject is
    // matched, not the login that was typed.
    [Fact]
    public async Task ALoginThatResolvesToADecoySubjectIsADecoy()
    {
        var catalog = new FakeDecoyCatalog();
        DecoyEntry entry = catalog.AddAccount(
            new("cloud", TestUserIds.Of("user-1")),
            "another-login@example.com"
        );
        var observer = new RecordingAttemptObserver();
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<IDecoyCatalog>(catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(observer);
        });
        await f.InitializeAsync();
        await f.SeedAsync();

        PasswordLoginResult result = await f.LoginAsync();

        Assert.Equal(PasswordLoginStatus.Failed, result.Status);
        Assert.Null(result.Proof);
        Assert.Equal(entry.Id, Assert.Single(observer.Attempts).DecoyEntryId);
    }

    // The account limit changes what a login may do with a password, not what
    // detection learns about it.
    [Fact]
    public async Task ADecoyPastTheLimitOfItsAccountStillReportsItsPassword()
    {
        AuthenticationSubject decoy = new("cloud", TestUserIds.Of("user-1"));
        var catalog = new FakeDecoyCatalog();
        catalog.AddAccount(decoy, "alice@example.com");
        var observer = new RecordingAttemptObserver();
        await using var f = new PasswordFixture(
            configure: options =>
                options.LoginNameLimits = [new(TimeSpan.FromHours(1), 1)],
            more: services =>
            {
                services.AddSingleton<IDecoyCatalog>(catalog);
                services.AddSingleton<IAuthenticationAttemptObserver>(observer);
            }
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        f.Resolver.Add("alice", decoy);
        await f.LoginAsync(password: "wrong password value");

        PasswordLoginResult result = await f.LoginAsync("alice");

        Assert.Equal(new(PasswordLoginStatus.Failed), result);
        Assert.Equal(
            [
                AuthenticationAttemptOutcome.Rejected,
                AuthenticationAttemptOutcome.ProofVerified,
            ],
            observer.Attempts.Select(attempt => attempt.Outcome)
        );
    }

    [Fact]
    public void ThePasswordServicesRegisterTheDecoyGate()
    {
        var services = new ServiceCollection();

        services.AddTasselliPasswords();

        Assert.Contains(services, descriptor =>
            descriptor.ServiceType == typeof(DecoyGate)
        );
    }

    private static async Task<LoginHost> StartAsync(
        FakeDecoyCatalog catalog,
        RecordingAttemptObserver observer,
        IPasswordHasher hasher
    )
    {
        LoginHost host = await LoginHost.StartAsync(services: services =>
        {
            services.AddSingleton<IDecoyCatalog>(catalog);
            services.AddSingleton<IAuthenticationAttemptObserver>(observer);
            services.AddSingleton(hasher);
        });
        host.Resolver.Add(DecoyLogin, Decoy);
        host.Resolver.Add(RealLogin, Real);
        await host.SeedAsync(Decoy);
        await host.SeedAsync(Real);
        using IServiceScope scope = host.App.Services.CreateScope();
        Assert.True(
            scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .Decoys.Enabled
        );
        return host;
    }

    private static async Task<Login> LoginAsync(
        LoginHost host,
        string login,
        string password
    )
    {
        LoginClient client = await host.ClientAsync(SessionProfile.Browser);
        Dictionary<string, int> before = await AuditAsync(host);
        using HttpResponseMessage response = await client.LoginAsync(
            login,
            password,
            requestId: InteractiveSessionService.NewRequestId()
        );
        string body = WithoutTrace(await response.Content.ReadAsStringAsync());
        Dictionary<string, int> after = await AuditAsync(host);
        return new(
            response.StatusCode,
            body,
            after
                .Select(row =>
                    (
                        row.Key,
                        Count: row.Value - before.GetValueOrDefault(row.Key)
                    )
                )
                .Where(row => row.Count != 0)
                .ToDictionary(row => row.Key, row => row.Count)
        );
    }

    // The body without its per-request traceId.
    private static string WithoutTrace(string body)
    {
        JsonObject json = JsonNode.Parse(body)!.AsObject();
        json.Remove("traceId");
        return json.ToJsonString();
    }

    private static async Task<Dictionary<string, int>> AuditAsync(
        LoginHost host
    )
    {
        await using PasswordContext context = host.F.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .GroupBy(row => row.EventCode)
            .Select(group => new { group.Key, Count = group.Count() })
            .ToDictionaryAsync(row => row.Key, row => row.Count);
    }

    private sealed record Login(
        HttpStatusCode Status,
        string Body,
        Dictionary<string, int> Writes
    );

    // Asks for a rehash on every correct password.
    private sealed class RehashingHasher : IPasswordHasher
    {
        private readonly Argon2idPasswordHasher _inner = new();

        public string Hash(string password) => _inner.Hash(password);

        public PasswordVerification Verify(
            string password,
            string expectedHash
        ) =>
            _inner.Verify(password, expectedHash) == PasswordVerification.Failed
                ? PasswordVerification.Failed
                : PasswordVerification.SuccessRehashNeeded;

        public bool IsSupportedHash(string storedHash) =>
            _inner.IsSupportedHash(storedHash);
    }
}
