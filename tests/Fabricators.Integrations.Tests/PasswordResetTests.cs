using System.Collections.Concurrent;
using System.Diagnostics;
using Fabricators.Application.Security;
using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.AspNetCore;
using Fabricators.Authentication.EntityFrameworkCore;
using Fabricators.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Integrations.Tests;

public sealed class PasswordResetTests
{
    private const string NewPassword = "a brand new passphrase";

    [Fact]
    public async Task ThePolicyOfTheLinksSubjectIsCheckedAfterTheTokenMatchedAndKeepsTheLink()
    {
        var provider = new SubjectPolicyProvider();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<IIdentityPolicyProvider>(provider)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string token = Assert.Single(r.Mailer.Links).Token;
        provider.Calls.Clear();

        // Each completion is its own request scope, as on a route.
        async Task<PasswordResetStatus> CompleteAsync(
            string value,
            string password
        )
        {
            using IServiceScope scope = r.F.NewScope();
            return await scope
                .ServiceProvider.GetRequiredService<PasswordResetService>()
                .CompleteAsync(value, password);
        }

        // A token that does not match never reaches the policy.
        Assert.Equal(
            PasswordResetStatus.Invalid,
            await CompleteAsync(token[..23] + new string('A', 43), "x")
        );
        Assert.Empty(provider.Calls);

        provider.SubjectMinimum = 30;
        Assert.Equal(
            PasswordResetStatus.PolicyRejected,
            await CompleteAsync(token, NewPassword)
        );
        Assert.Equal(r.F.Subject, Assert.Single(provider.Calls));

        provider.SubjectMinimum = 12;
        Assert.Equal(
            PasswordResetStatus.Completed,
            await CompleteAsync(token, NewPassword)
        );
    }

    [Fact]
    public async Task RequestedLinkResetsThePasswordOnceAndIsStoredAsADigest()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        AuthenticationAccount before = await r.F.AccountAsync();

        await r.Reset.RequestAsync(
            "  ALICE@example.com ",
            PasswordFixture.Network
        );

        PasswordResetLink link = Assert.Single(r.Mailer.Links);
        Assert.Equal(r.F.Subject, link.Subject);
        Assert.Equal(r.F.Clock.GetUtcNow().AddMinutes(30), link.ExpiresAt);
        Assert.Equal("[password reset link]", link.ToString());
        await using (PrimitivesContext context = r.Intents.CreateDbContext())
        {
            OneTimeIntentRecord row = await context
                .Set<OneTimeIntentRecord>()
                .SingleAsync();
            Assert.Equal(PasswordResetService.Purpose, row.Purpose);
            Assert.Equal(before.CredentialVersion, row.CredentialVersion);
            Assert.DoesNotContain(
                link.Token[23..],
                row.TokenHash,
                StringComparison.Ordinal
            );
        }

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(link.Token, NewPassword)
        );
        Assert.Equal(
            PasswordResetStatus.AlreadyUsed,
            await r.Reset.CompleteAsync(link.Token, NewPassword)
        );

        AuthenticationAccount after = await r.F.AccountAsync();
        Assert.Equal(before.CredentialVersion + 1, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion + 1, after.SecurityVersion);
        Assert.Equal(
            1,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
        Assert.Equal(
            PasswordLoginStatus.Failed,
            (await r.F.LoginAsync()).Status
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync(password: NewPassword)).Status
        );
        await using PrimitivesContext finished = r.Intents.CreateDbContext();
        Assert.NotNull(
            (
                await finished.Set<OneTimeIntentRecord>().SingleAsync()
            ).FinishedUtcTicks
        );
    }

    [Theory]
    [InlineData(FactorChangeSessionEffect.RevokeAll, false)]
    [InlineData(FactorChangeSessionEffect.Preserve, true)]
    public async Task ResetSessionEffectDecidesWhetherSessionsSurvive(
        FactorChangeSessionEffect effect,
        bool survives
    )
    {
        await using var r = new ResetFixture(options =>
            options.ResetSessionEffect = effect
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult login = await r.F.LoginAsync(client: client);
        SessionGrant grant = await r.F.Sessions.LoginWithInformationAsync(
            r.F.Subject,
            login.Proof!.Token,
            InteractiveSessionService.NewRequestId(),
            client,
            null
        );
        SessionClient session = new(
            grant.Session.Profile,
            grant.Session.ClientId,
            grant.Binding
        );
        await r.F.Sessions.AuthenticateAsync(grant.AccessToken, session);
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );

        Task<SessionIdentity> authenticate = r.F.Sessions.AuthenticateAsync(
            grant.AccessToken,
            session
        );
        if (survives)
        {
            await authenticate;
        }
        else
        {
            await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
                authenticate
            );
        }
    }

    [Fact]
    public async Task UnknownInvalidAndFailedDeliveriesAnswerLikeAKnownLogin()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        r.F.Resolver.Add("other@example.com", new("elsewhere", "user-9"));

        await r.Reset.RequestAsync(
            "nobody@example.com",
            PasswordFixture.Network
        );
        await r.Reset.RequestAsync("", PasswordFixture.Network);
        await r.Reset.RequestAsync(null!, PasswordFixture.Network);
        await r.Reset.RequestAsync("bad\nlogin", PasswordFixture.Network);
        await r.Reset.RequestAsync(
            new string('a', 300),
            PasswordFixture.Network
        );
        await r.Reset.RequestAsync(
            "other@example.com",
            PasswordFixture.Network
        );
        Assert.Empty(r.Mailer.Links);
        // Invalid logins never reach the resolver.
        Assert.Equal(
            ["nobody@example.com", "other@example.com"],
            r.F.Resolver.Calls
        );

        r.Mailer.Failure = new InvalidOperationException("smtp down");
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        Assert.Empty(r.Mailer.Links);
        Assert.Equal(1, r.Mailer.Attempts);
    }

    [Fact]
    public async Task KnownAndUnknownRequestsTakeTheSameTime()
    {
        await using var r = new ResetFixture(options =>
        {
            options.ResetMinimumDuration = TimeSpan.FromMilliseconds(300);
            options.ResetPairLimit = new(TimeSpan.FromHours(1), 100);
            options.ResetLoginLimits = [new(TimeSpan.FromHours(1), 100)];
        });
        await r.InitializeAsync();
        await r.F.SeedAsync();
        // Warm up both paths.
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        await r.Reset.RequestAsync(
            "nobody@example.com",
            PasswordFixture.Network
        );

        List<TimeSpan> known = [];
        List<TimeSpan> unknown = [];
        for (int i = 0; i < 3; i++)
        {
            known.Add(
                await TimeAsync(() =>
                    r.Reset.RequestAsync(
                        "alice@example.com",
                        PasswordFixture.Network
                    )
                )
            );
            unknown.Add(
                await TimeAsync(() =>
                    r.Reset.RequestAsync(
                        "nobody@example.com",
                        PasswordFixture.Network
                    )
                )
            );
        }

        Assert.Equal(4, r.Mailer.Links.Count);
        Assert.All(known.Concat(unknown), elapsed =>
            Assert.True(elapsed >= TimeSpan.FromMilliseconds(290))
        );
        TimeSpan difference = Median(known) - Median(unknown);
        Assert.True(
            difference.Duration() < TimeSpan.FromMilliseconds(150),
            $"known {Median(known)} unknown {Median(unknown)}"
        );
    }

    [Fact]
    public async Task PairAndLoginLimitsEndSilentlyWhileTheNetworkLimitAnswers429()
    {
        await using var r = new ResetFixture(options =>
        {
            options.ResetLoginLimits = [new(TimeSpan.FromHours(1), 5)];
            options.ResetNetworkLimit = new(TimeSpan.FromHours(1), 6);
        });
        await r.InitializeAsync();

        // Pair (1 h, 3): a fourth request from one network sends nothing, a
        // second network still gets a link.
        for (int i = 0; i < 4; i++)
        {
            await r.Reset.RequestAsync("alice@example.com", "203.0.113.1");
        }
        Assert.Equal(3, r.Mailer.Links.Count);
        await r.Reset.RequestAsync("ALICE@example.com", "203.0.113.2");
        Assert.Equal(4, r.Mailer.Links.Count);

        // Login (1 h, 5 here): capped across networks.
        await r.Reset.RequestAsync("alice@example.com", "203.0.113.3");
        await r.Reset.RequestAsync("alice@example.com", "203.0.113.4");
        Assert.Equal(5, r.Mailer.Links.Count);

        // Network (1 h, 6 here): 203.0.113.1 spent four; known and unknown
        // logins are refused alike.
        await r.Reset.RequestAsync("nobody@example.com", "203.0.113.1");
        await r.Reset.RequestAsync("nobody@example.com", "203.0.113.1");
        foreach (
            string login in new[] { "alice@example.com", "nobody@example.com" }
        )
        {
            StrongAuthenticationException full =
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    r.Reset.RequestAsync(login, "203.0.113.1")
                );
            Assert.Equal("Authentication.AttemptsExceeded", full.Code);
            Assert.True(full.RetryAfterSeconds > 0);
        }

        // Without a client network the network-scoped keys are skipped.
        for (int i = 0; i < 8; i++)
        {
            await r.Reset.RequestAsync("nobody@example.com", "anonymous");
            await r.Reset.RequestAsync("nobody@example.com", null);
        }
    }

    [Fact]
    public async Task CompletionReportsEachLinkState()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();

        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync("not a token", NewPassword)
        );
        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync(null!, NewPassword)
        );
        string forged =
            Convert
                .ToBase64String(Guid.NewGuid().ToByteArray())
                .TrimEnd('=')
                .Replace('+', '-')
                .Replace('/', '_')
            + "."
            + AuthenticationRules.Token();
        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync(forged, NewPassword)
        );

        // The length policy is checked before the link is spent.
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string first = r.Mailer.Links.Last().Token;
        Assert.Equal(
            PasswordResetStatus.PolicyRejected,
            await r.Reset.CompleteAsync(first, "short")
        );
        Assert.Equal(
            PasswordResetStatus.PolicyRejected,
            await r.Reset.CompleteAsync(first, new string('x', 129))
        );

        // A second outstanding link dies with the first completion.
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string second = r.Mailer.Links.Last().Token;
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(first, NewPassword)
        );
        Assert.Equal(
            PasswordResetStatus.CredentialChanged,
            await r.Reset.CompleteAsync(second, NewPassword)
        );

        // A password set after issue also kills the link.
        await r.Reset.RequestAsync("alice@example.com", "203.0.113.9");
        string third = r.Mailer.Links.Last().Token;
        await r.F.SeedAsync();
        Assert.Equal(
            PasswordResetStatus.CredentialChanged,
            await r.Reset.CompleteAsync(third, NewPassword)
        );

        await r.Reset.RequestAsync("alice@example.com", "203.0.113.9");
        string expiring = r.Mailer.Links.Last().Token;
        r.F.Clock.Advance(TimeSpan.FromMinutes(31));
        Assert.Equal(
            PasswordResetStatus.Expired,
            await r.Reset.CompleteAsync(expiring, NewPassword)
        );
    }

    [Fact]
    public async Task EligibilityIsCheckedAgainAtCompletion()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        AuthenticationAccount before = await r.F.AccountAsync();

        r.Principals.Enabled = false;

        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );
        Assert.Equal(
            before.CredentialVersion,
            (await r.F.AccountAsync()).CredentialVersion
        );
        Assert.Equal(
            0,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
    }

    [Fact]
    public async Task ConcurrentCompletionsOfOneLinkWriteOnce()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string token = Assert.Single(r.Mailer.Links).Token;

        PasswordResetStatus[] results = await Task.WhenAll(
            Enumerable
                .Range(0, 4)
                .Select(i =>
                    Task.Run(async () =>
                    {
                        using IServiceScope scope = r.F.NewScope();
                        return await scope
                            .ServiceProvider.GetRequiredService<PasswordResetService>()
                            .CompleteAsync(token, NewPassword + i);
                    })
                )
        );

        Assert.Single(results, status =>
            status == PasswordResetStatus.Completed
        );
        Assert.Equal(
            1,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
    }

    [Fact]
    public async Task IfAbsentImportKeepsAnOutstandingResetLinkValid()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string token = Assert.Single(r.Mailer.Links).Token;

        Assert.Equal(
            PasswordImportStatus.Imported,
            await r.F.Passwords.ImportAsync(
                r.F.Subject,
                new Argon2idPasswordHasher().Hash(PasswordFixture.Password),
                "lab:password-backfill"
            )
        );

        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(token, NewPassword)
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync(password: NewPassword)).Status
        );
    }

    [Fact]
    public async Task ResetIsOptInAndChecksItsDependenciesAtStart()
    {
        Assert.False(new PasswordCredentialOptions().ResetEnabled);
        Action<PasswordCredentialOptions>[] invalid =
        [
            options => options.ResetLifetime = TimeSpan.FromMinutes(4),
            options => options.ResetLifetime = TimeSpan.FromHours(25),
            options => options.ResetMinimumDuration = TimeSpan.FromSeconds(-1),
            options => options.ResetMinimumDuration = TimeSpan.FromSeconds(3),
            options => options.ResetPairLimit = new(TimeSpan.FromHours(1), 0),
            options => options.ResetLoginLimits = [],
            options => options.ResetNetworkLimit = null!,
            options =>
                options.ResetSessionEffect = (FactorChangeSessionEffect)9,
        ];
        foreach (Action<PasswordCredentialOptions> configure in invalid)
        {
            var options = new PasswordCredentialOptions();
            configure(options);
            Assert.False(options.IsValid());
        }

        // A phase A host without reset dependencies still starts; resolving
        // the reset service is a host error.
        await using (var f = new PasswordFixture())
        {
            await f.InitializeAsync();
            Assert.Throws<InvalidOperationException>(() =>
                f.Services.GetRequiredService<PasswordResetService>()
            );
        }

        await using ServiceProvider missing = new ServiceCollection()
            .AddSingleton<IPasswordHasher, Argon2idPasswordHasher>()
            .AddFoundationPasswords(options => options.ResetEnabled = true)
            .BuildServiceProvider();
        OptionsValidationException error =
            Assert.Throws<OptionsValidationException>(() =>
                missing
                    .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                    .Value
            );
        Assert.Contains(
            "Password reset needs",
            error.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task IdentityOptionsReachTheResetServiceAndFactsDecideEligibility()
    {
        var facts = new IdentityFactsSource();
        var intents = new PrimitivesFixture();
        var mailer = new RecordingMailer();
        AuthenticationSubject subject = new("cloud", "user-1");
        facts.Principals[subject] = new(subject, ["member"]);
        await using var f = new PasswordFixture(more: services =>
        {
            ResetFixture.AddResetServices(services, intents, mailer);
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddFoundationIdentity(options =>
            {
                options.Password.ResetEnabled = true;
                options.Password.ResetLifetime = TimeSpan.FromHours(2);
                options.Password.ResetMinimumDuration = TimeSpan.Zero;
            });
        });
        await using (intents)
        {
            await f.InitializeAsync();
            await intents.InitializeAsync();
            await f.Passwords.SetPasswordAsync(
                subject,
                PasswordFixture.Password,
                "test:seed",
                FactorChangeSessionEffect.Preserve
            );
            PasswordResetService reset =
                f.Services.GetRequiredService<PasswordResetService>();

            await reset.RequestAsync(
                "alice@example.com",
                PasswordFixture.Network
            );
            await reset.RequestAsync("alice@example.com", "203.0.113.9");

            Assert.Equal(2, mailer.Links.Count);
            Assert.Equal(
                f.Clock.GetUtcNow().AddHours(2),
                mailer.Links.First().ExpiresAt
            );
            Assert.Equal(
                PasswordResetStatus.Completed,
                await reset.CompleteAsync(
                    mailer.Links.First().Token,
                    NewPassword
                )
            );

            await reset.RequestAsync("alice@example.com", "203.0.113.10");
            facts.Principals[subject] = null;
            using IServiceScope request = f.NewScope();
            Assert.Equal(
                PasswordResetStatus.Invalid,
                await request
                    .ServiceProvider.GetRequiredService<PasswordResetService>()
                    .CompleteAsync(mailer.Links.Last().Token, NewPassword)
            );
        }
    }

    private static async Task<TimeSpan> TimeAsync(Func<Task> action)
    {
        var watch = Stopwatch.StartNew();
        await action();
        return watch.Elapsed;
    }

    private static TimeSpan Median(List<TimeSpan> values) =>
        values.Order().ElementAt(values.Count / 2);
}

internal sealed class RecordingMailer : IPasswordResetMailer
{
    private int _attempts;

    public ConcurrentQueue<PasswordResetLink> Links { get; } = new();

    public Exception? Failure { get; set; }

    public int Attempts => Volatile.Read(ref _attempts);

    public Task SendAsync(
        PasswordResetLink link,
        CancellationToken cancellationToken
    )
    {
        Interlocked.Increment(ref _attempts);
        if (Failure is { } failure)
        {
            throw failure;
        }
        Links.Enqueue(link);
        return Task.CompletedTask;
    }
}

// Answers 8 for anonymous checks and SubjectMinimum once a subject is known.
internal sealed class SubjectPolicyProvider : IIdentityPolicyProvider
{
    public int SubjectMinimum { get; set; } = 12;
    public List<AuthenticationSubject?> Calls { get; } = [];

    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        Calls.Add(context.Subject);
        return ValueTask.FromResult(
            new PasswordPolicy(
                context.Subject is null ? 8 : SubjectMinimum,
                128
            )
        );
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(new MfaPolicy());
}

internal sealed class ResetFixture : IAsyncDisposable
{
    public PrimitivesFixture Intents { get; } = new();
    public RecordingMailer Mailer { get; } = new();
    public SessionPrincipalSource Principals { get; }
    public PasswordFixture F { get; }

    public PasswordResetService Reset =>
        F.Services.GetRequiredService<PasswordResetService>();

    public ResetFixture(
        Action<PasswordCredentialOptions>? configure = null,
        Action<IServiceCollection>? more = null
    )
    {
        Principals = new(new("cloud", "user-1"));
        F = new PasswordFixture(
            configure: options =>
            {
                options.ResetEnabled = true;
                options.ResetMinimumDuration = TimeSpan.Zero;
                configure?.Invoke(options);
            },
            more: services =>
            {
                AddResetServices(services, Intents, Mailer);
                services.AddSingleton<ISessionPrincipalSource>(Principals);
                more?.Invoke(services);
            }
        );
    }

    public static void AddResetServices(
        IServiceCollection services,
        PrimitivesFixture intents,
        IPasswordResetMailer mailer
    )
    {
        services.AddSingleton<IDbContextFactory<PrimitivesContext>>(intents);
        services.AddFoundationOneTimeIntentStore<PrimitivesContext>();
        services.AddFoundationOneTimeIntents();
        services.AddSingleton(mailer);
        services.AddInteractiveSessions(options =>
        {
            options.Authority = "cloud";
            options.ApplicationId = "test-product";
        });
    }

    public async Task InitializeAsync()
    {
        await F.InitializeAsync();
        await Intents.InitializeAsync();
    }

    public async ValueTask DisposeAsync()
    {
        await F.DisposeAsync();
        await Intents.DisposeAsync();
    }
}
