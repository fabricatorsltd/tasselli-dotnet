using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Integrations.Tests;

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

        // One provider call per completion, for the link's subject only.
        provider.SubjectMinimum = 12;
        provider.Calls.Clear();
        Assert.Equal(
            PasswordResetStatus.Completed,
            await CompleteAsync(token, NewPassword)
        );
        Assert.Equal(r.F.Subject, Assert.Single(provider.Calls));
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

        r.IntentCommands.Clear();
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(link.Token, NewPassword)
        );
        // The policy check and the consumption share one read of the link.
        Assert.Equal(1, r.IntentCommands.Of("SELECT", "one_time_intents"));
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
        r.F.Resolver.Add(
            "other@example.com",
            new("elsewhere", TestUserIds.Of("user-9"))
        );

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
    public async Task ALoginThatCannotExistSpendsTheNetworkLimit()
    {
        await using var r = new ResetFixture(options =>
            options.ResetNetworkLimit = new(TimeSpan.FromHours(1), 2)
        );
        await r.InitializeAsync();

        await r.Reset.RequestAsync("", PasswordFixture.Network);
        await r.Reset.RequestAsync(
            new string('a', 300),
            PasswordFixture.Network
        );

        StrongAuthenticationException full =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                r.Reset.RequestAsync("", PasswordFixture.Network)
            );
        Assert.Equal("Authentication.AttemptsExceeded", full.Code);
        Assert.True(full.RetryAfterSeconds > 0);
        await r.Reset.RequestAsync("", "203.0.113.2");
        await r.Reset.RequestAsync("", null);
    }

    [Theory]
    [InlineData(false, false, 1)]
    [InlineData(true, false, 0)]
    [InlineData(true, true, 1)]
    public async Task AHostCanSendResetLinksOnlyToAccountsWithAPassword(
        bool required,
        bool seeded,
        int links
    )
    {
        await using var r = new ResetFixture(options =>
            options.ResetRequiresPassword = required
        );
        await r.InitializeAsync();
        if (seeded)
        {
            await r.F.SeedAsync();
        }

        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        Assert.Equal(links, r.Mailer.Links.Count);

        // Staff decides for itself.
        await r.Reset.IssueForSubjectAsync(
            r.F.Subject,
            "staff:42",
            revokeSessions: false
        );
        Assert.Equal(links + 1, r.Mailer.Links.Count);
    }

    [Fact]
    public async Task KnownAndUnknownRequestsTakeTheSameTime()
    {
        await using var r = new ResetFixture(options =>
        {
            options.ResetMinimumDuration = TimeSpan.FromMilliseconds(300);
            options.ResetPairLimit = new(TimeSpan.FromHours(1), 100);
            options.ResetLoginLimits = [new(TimeSpan.FromHours(1), 100)];
            options.ResetAccountLimits = [new(TimeSpan.FromHours(1), 100)];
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheAccountLimitIsOnByDefaultAndAHostCanDisableIt(
        bool disabled
    )
    {
        var resolver = new LoginResolver();
        await using var r = new ResetFixture(
            options =>
            {
                if (disabled)
                {
                    options.ResetAccountLimits = [];
                }
            },
            services =>
                services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        string[] logins = ["alice@example.com", "alice.alias", "alice.other"];
        foreach (string login in logins)
        {
            resolver.Add(login, r.F.Subject);
        }
        int sent = 0;

        // Requests rotate over three logins of one account and a fresh
        // network each, so no login, pair or network key fills first.
        async Task RequestAsync(int count)
        {
            for (int i = 0; i < count; i++, sent++)
            {
                await r.Reset.RequestAsync(
                    logins[sent % logins.Length],
                    "198.51.100." + (sent + 1)
                );
            }
        }

        // The 11th request in an hour answers like any request (no
        // exception, as for an unknown login) and sends nothing.
        await RequestAsync(11);
        Assert.Equal(disabled ? 11 : 10, r.Mailer.Links.Count);
        if (disabled)
        {
            return;
        }

        // Two more hours fill the day: the 31st request in a day is silent.
        r.F.Clock.Advance(TimeSpan.FromMinutes(61));
        await RequestAsync(10);
        r.F.Clock.Advance(TimeSpan.FromMinutes(61));
        await RequestAsync(10);
        Assert.Equal(30, r.Mailer.Links.Count);
        r.F.Clock.Advance(TimeSpan.FromMinutes(61));
        await RequestAsync(1);
        Assert.Equal(30, r.Mailer.Links.Count);
        Assert.Equal(
            [new(TimeSpan.FromHours(1), 10), new(TimeSpan.FromDays(1), 30)],
            new PasswordCredentialOptions().ResetAccountLimits.ToArray()
        );
    }

    [Fact]
    public async Task TwoLoginsOfOneAccountShareTheAccountLimitAndADecoySpendsItAlike()
    {
        var resolver = new LoginResolver();
        var catalog = new FakeDecoyCatalog();
        var attempts = new RecordingAttemptObserver();
        AuthenticationSubject decoy = new("cloud", TestUserIds.Of("decoy-1"));
        await using var r = new ResetFixture(
            options =>
                options.ResetAccountLimits = [new(TimeSpan.FromHours(1), 1)],
            services =>
            {
                services.AddSingleton<IAuthenticationAccountResolver>(resolver);
                services.AddSingleton<IDecoyCatalog>(catalog);
                services.AddSingleton<IAuthenticationAttemptObserver>(attempts);
            }
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        resolver.Add("alice@example.com", r.F.Subject);
        resolver.Add("alice.alias", r.F.Subject);
        resolver.Add("decoy@example.test", decoy);
        resolver.Add("decoy.alias", decoy);
        catalog.AddAccount(decoy, "decoy@example.test");

        // Every request answers alike; the second login of each account
        // finds its account key full and ends silently.
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        await r.Reset.RequestAsync("alice.alias", "203.0.113.9");
        await r.Reset.RequestAsync(
            "decoy@example.test",
            PasswordFixture.Network
        );
        await r.Reset.RequestAsync("decoy.alias", "203.0.113.9");

        Assert.Equal(r.F.Subject, Assert.Single(r.Mailer.Links).Subject);
        // Only the first decoy request got past the account key, as only
        // the first real request was mailed.
        Assert.Equal(decoy, Assert.Single(attempts.Attempts).Subject);
    }

    [Fact]
    public void AccountLimitsAreOptionalAndBoundedLikeTheOtherLimits()
    {
        AttemptLimit hour = new(TimeSpan.FromHours(1), 3);
        ImmutableArray<AttemptLimit>[] valid =
        [
            [],
            [hour],
            [hour, new(TimeSpan.FromDays(1), 10)],
        ];
        ImmutableArray<AttemptLimit>[] invalid =
        [
            default,
            [hour, hour],
            [new(TimeSpan.FromHours(1), 0)],
            [
                hour,
                new(TimeSpan.FromHours(2), 3),
                new(TimeSpan.FromHours(3), 3),
                new(TimeSpan.FromHours(4), 3),
                new(TimeSpan.FromHours(5), 3),
            ],
        ];
        foreach (ImmutableArray<AttemptLimit> limits in valid)
        {
            Assert.True(
                new PasswordCredentialOptions
                {
                    ResetAccountLimits = limits,
                }.IsValid()
            );
            Assert.True(
                new TasselliIdentityOptions
                {
                    EmailLink = new() { AccountLimits = limits },
                }.IsValid()
            );
        }
        foreach (ImmutableArray<AttemptLimit> limits in invalid)
        {
            Assert.False(
                new PasswordCredentialOptions
                {
                    ResetAccountLimits = limits,
                }.IsValid()
            );
            Assert.False(
                new TasselliIdentityOptions
                {
                    EmailLink = new() { AccountLimits = limits },
                }.IsValid()
            );
        }
        var copy = new PasswordCredentialOptions();
        new PasswordCredentialOptions { ResetAccountLimits = [hour] }.CopyTo(
            copy
        );
        Assert.Equal(hour, Assert.Single(copy.ResetAccountLimits));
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
    public async Task ABlockedAccountSpendsAnOutstandingLinkAndAnUnblockDoesNotReviveIt()
    {
        var resolver = new LoginResolver();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        resolver.Add("alice@example.com", r.F.Subject);
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");
        string[] tokens = [.. r.Mailer.Links.Select(link => link.Token)];
        Assert.Equal(2, tokens.Length);
        AuthenticationAccount before = await r.F.AccountAsync();

        // Both links were issued while the account was active.
        resolver.Add("alice@example.com", r.F.Subject, "suspended");
        foreach (string token in tokens)
        {
            Assert.Equal(
                PasswordResetStatus.Blocked,
                await r.Reset.CompleteAsync(token, NewPassword)
            );
        }
        Assert.Equal(
            2,
            await r.F.AuditCountAsync("Authentication.LoginBlocked")
        );

        // The links stay spent after the account is unblocked.
        resolver.Add("alice@example.com", r.F.Subject);
        foreach (string token in tokens)
        {
            Assert.Equal(
                PasswordResetStatus.AlreadyUsed,
                await r.Reset.CompleteAsync(token, NewPassword)
            );
        }
        Assert.Equal(
            before.CredentialVersion,
            (await r.F.AccountAsync()).CredentialVersion
        );
        Assert.Equal(
            0,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
        Assert.Equal(
            PasswordLoginStatus.Failed,
            (await r.F.LoginAsync(password: NewPassword)).Status
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARequestedLinkNeedsItsLoginToNameTheAccountStill(
        bool reassigned
    )
    {
        var resolver = new LoginResolver();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        resolver.Add("alice@example.com", r.F.Subject);
        resolver.Add("alice", r.F.Subject);
        foreach (string login in (string[])["alice@example.com", "alice"])
        {
            await r.Reset.RequestAsync(login, PasswordFixture.Network);
        }
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");
        PasswordResetLink[] links = [.. r.Mailer.Links];
        Assert.Equal(3, links.Length);
        await using (PrimitivesContext context = r.Intents.CreateDbContext())
        {
            Assert.Equal(
                ["", "alice", "alice@example.com"],
                (
                    await context
                        .Set<OneTimeIntentRecord>()
                        .Select(row => row.Login ?? "")
                        .ToListAsync()
                ).Order(StringComparer.Ordinal)
            );
        }
        AuthenticationAccount before = await r.F.AccountAsync();

        if (reassigned)
        {
            resolver.Add(
                "alice@example.com",
                new AuthenticationSubject("cloud", TestUserIds.Of("user-2"))
            );
        }
        else
        {
            resolver.Remove("alice@example.com");
        }

        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync(links[0].Token, NewPassword)
        );
        Assert.Equal(
            before.CredentialVersion,
            (await r.F.AccountAsync()).CredentialVersion
        );
        Assert.Equal(
            PasswordResetStatus.AlreadyUsed,
            await r.Reset.CompleteAsync(links[0].Token, NewPassword)
        );
        // A login that still names the account, or no login at all, works.
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(
                links[reassigned ? 1 : 2].Token,
                NewPassword
            )
        );
        await using PrimitivesContext spent = r.Intents.CreateDbContext();
        Assert.False(
            await spent
                .Set<OneTimeIntentRecord>()
                .AnyAsync(row =>
                    row.Login != null && row.ConsumedUtcTicks != null
                )
        );
    }

    [Fact]
    public async Task AResolverFailureAfterTheLinkIsSpentKeepsItSpentAndThePasswordUnchanged()
    {
        var resolver = new FailingSubjectResolver();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        resolver.Logins.Add("alice@example.com", r.F.Subject);
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        string token = Assert.Single(r.Mailer.Links).Token;
        AuthenticationAccount before = await r.F.AccountAsync();

        resolver.FailSubject = true;
        await Assert.ThrowsAsync<TimeoutException>(() =>
            r.Reset.CompleteAsync(token, NewPassword)
        );

        // Accepted 0.29 behavior (2.13-1): the user requests a new link.
        resolver.FailSubject = false;
        Assert.Equal(
            PasswordResetStatus.AlreadyUsed,
            await r.Reset.CompleteAsync(token, NewPassword)
        );
        Assert.Equal(
            before.CredentialVersion,
            (await r.F.AccountAsync()).CredentialVersion
        );
        Assert.Equal(
            0,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync()).Status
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
            .AddTasselliPasswords(options => options.ResetEnabled = true)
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
    public void AResolverThatOverridesOnlyOneMethodFailsStartNotTheFirstRequest()
    {
        static void Fails(Action<IServiceCollection> register)
        {
            ServiceCollection services = new();
            services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
            register(services);
            using ServiceProvider provider = services.BuildServiceProvider();
            OptionsValidationException error =
                Assert.Throws<OptionsValidationException>(() =>
                {
                    _ = provider
                        .GetRequiredService<
                            IOptions<PasswordCredentialOptions>
                        >()
                        .Value;
                    _ = provider
                        .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                        .Value;
                });
            Assert.Contains(
                "overrides only one of",
                error.Message,
                StringComparison.Ordinal
            );
        }

        // A reset-only host that overrides only ResolveLoginAsync.
        Fails(services =>
            services
                .AddTasselliPasswords(options => options.ResetEnabled = true)
                .AddScoped<
                    IAuthenticationAccountResolver,
                    ResetLoginOnlyResolver
                >()
        );
        Fails(services =>
            services
                .AddSingleton<IAuthenticationAccountResolver>(
                    new ResetLoginOnlyResolver()
                )
                .AddTasselliIdentityPolicy(_ => { })
        );

        // Both or neither overridden starts.
        foreach (
            Type resolver in new[]
            {
                typeof(LoginResolver),
                typeof(FindOnlyResolver),
            }
        )
        {
            ServiceCollection services = new();
            services.AddSingleton<IPasswordHasher, Argon2idPasswordHasher>();
            services.AddTasselliPasswords();
            services.AddTasselliIdentityPolicy(_ => { });
            services.AddScoped(
                typeof(IAuthenticationAccountResolver),
                resolver
            );
            using ServiceProvider provider = services.BuildServiceProvider();
            Assert.NotNull(
                provider
                    .GetRequiredService<IOptions<PasswordCredentialOptions>>()
                    .Value
            );
            Assert.NotNull(
                provider
                    .GetRequiredService<IOptions<TasselliIdentityOptions>>()
                    .Value
            );
        }
    }

    [Fact]
    public async Task IdentityOptionsReachTheResetServiceAndFactsDecideEligibility()
    {
        var facts = new IdentityFactsSource();
        var intents = new PrimitivesFixture();
        var mailer = new RecordingMailer();
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));
        facts.Principals[subject] = new(subject, ["member"]);
        await using var f = new PasswordFixture(more: services =>
        {
            ResetFixture.AddResetServices(services, intents, mailer);
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddTasselliIdentity(options =>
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

    [Fact]
    public async Task AnIdentityCompletionAsksThePolicyProviderOnlyForTheLinksSubject()
    {
        var facts = new IdentityFactsSource();
        var intents = new PrimitivesFixture();
        var mailer = new RecordingMailer();
        var provider = new CountingPolicyProvider();
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));
        facts.Principals[subject] = new(subject, ["member"]);
        await using var f = new PasswordFixture(more: services =>
        {
            ResetFixture.AddResetServices(services, intents, mailer);
            services.AddSingleton<IAuthenticationFactsSource>(facts);
            services.AddSingleton<IIdentityPolicyProvider>(provider);
            services.AddTasselliIdentity(options =>
            {
                options.Password.ResetEnabled = true;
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
            // A self-service link, then a staff link; each completion bumps
            // the credential version, so each link is issued after the last.
            for (int i = 0; i < 2; i++)
            {
                using (IServiceScope issue = f.NewScope())
                {
                    PasswordResetService service =
                        issue.ServiceProvider.GetRequiredService<PasswordResetService>();
                    if (i == 0)
                    {
                        await service.RequestAsync(
                            "alice@example.com",
                            PasswordFixture.Network
                        );
                    }
                    else
                    {
                        await service.IssueForSubjectAsync(
                            subject,
                            "staff:42",
                            revokeSessions: false
                        );
                    }
                }
                string token = mailer.Links.Last().Token;
                provider.Calls.Clear();
                using IServiceScope request = f.NewScope();
                Assert.Equal(
                    PasswordResetStatus.Completed,
                    await request
                        .ServiceProvider.GetRequiredService<PasswordResetService>()
                        .CompleteAsync(token, NewPassword + i)
                );
                Assert.Equal(
                    ("password", (AuthenticationSubject?)subject),
                    Assert.Single(provider.Calls, call =>
                        call.Kind == "password"
                    )
                );
                Assert.DoesNotContain(provider.Calls, call =>
                    call.Subject is null
                );
            }
        }
    }

    [Fact]
    public async Task SelfServiceLinksNameTheirIssuerAndCarryOnlyTheGivenContext()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        var context = new Dictionary<string, string>
        {
            ["brand"] = "context-marker-7f3a",
            ["locale"] = "it-IT",
        };

        // The 0.26 call shapes still bind and send no context.
        await r.Reset.RequestAsync("alice@example.com", "203.0.113.20");
        await r.Reset.RequestAsync(
            "alice@example.com",
            "203.0.113.21",
            CancellationToken.None
        );
        await r.Reset.RequestAsync(
            "alice@example.com",
            "203.0.113.22",
            context
        );
        context["brand"] = "changed after the call";
        context["extra"] = "added after the call";

        PasswordResetLink[] links = [.. r.Mailer.Links];
        Assert.Equal(3, links.Length);
        Assert.All(links, link =>
        {
            Assert.Same(PasswordResetIssuer.SelfService, link.Issuer);
            Assert.Equal(PasswordResetIssuerKind.SelfService, link.Issuer.Kind);
            Assert.Null(link.Issuer.ActorKey);
        });
        Assert.Null(links[0].Context);
        Assert.Null(links[1].Context);
        Assert.Equal(
            new Dictionary<string, string>
            {
                ["brand"] = "context-marker-7f3a",
                ["locale"] = "it-IT",
            },
            links[2].Context
        );
        Assert.Equal("[password reset link]", links[2].ToString());
        string stored = await r.StoredTextAsync();
        // The scan reads the intent rows, so the marker would show.
        Assert.Contains(
            PasswordResetService.Purpose,
            stored,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            "context-marker-7f3a",
            stored,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("it-IT", stored, StringComparison.Ordinal);
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(links[2].Token, NewPassword)
        );
    }

    [Theory]
    [MemberData(nameof(InvalidContexts), DisableDiscoveryEnumeration = true)]
    public async Task AContextBeyondTheLimitsThrowsWhetherOrNotTheLoginExists(
        Dictionary<string, string> context
    )
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();

        foreach (
            string login in new[] { "alice@example.com", "nobody@example.com" }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>(nameof(context), () =>
                r.Reset.RequestAsync(login, PasswordFixture.Network, context)
            );
        }
        Assert.Equal(0, r.Mailer.Attempts);
        await using PrimitivesContext stored = r.Intents.CreateDbContext();
        Assert.Equal(0, await stored.Set<OneTimeIntentRecord>().CountAsync());
    }

    [Fact]
    public async Task AContextAtTheLimitsReachesTheMailer()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        var context = Enumerable
            .Range(0, PasswordResetLink.MaximumContextEntries)
            .ToDictionary(
                i =>
                    i.ToString(
                        "D2",
                        System.Globalization.CultureInfo.InvariantCulture
                    )
                    + new string(
                        'k',
                        PasswordResetLink.MaximumContextKeyLength - 2
                    ),
                _ => new string(
                    'v',
                    PasswordResetLink.MaximumContextValueLength
                )
            );
        context[context.Keys.First()] = "";

        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network,
            context
        );

        Assert.Equal(context, Assert.Single(r.Mailer.Links).Context);
    }

    [Fact]
    public async Task ANullPasswordIsRefusedBeforeTheTokenIsRead()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();

        Assert.Equal(
            PasswordResetStatus.PolicyRejected,
            await r.Reset.CompleteAsync("not a token", null!)
        );
    }

    // The count a dictionary reports and the entries it enumerates are
    // checked apart: either one beyond the limits, or a repeated key,
    // refuses the context.
    [Fact]
    public async Task AContextWhoseCountOrEntriesMisreportItselfThrows()
    {
        await using var r = new ResetFixture();
        await r.InitializeAsync();
        await r.F.SeedAsync();
        var many = Enumerable
            .Range(0, PasswordResetLink.MaximumContextEntries + 1)
            .Select(i =>
                KeyValuePair.Create(
                    "key"
                        + i.ToString(
                            System.Globalization.CultureInfo.InvariantCulture
                        ),
                    "value"
                )
            )
            .ToList();

        foreach (
            MisreportedContext context in new[]
            {
                new MisreportedContext(
                    PasswordResetLink.MaximumContextEntries + 1,
                    [KeyValuePair.Create("key", "value")]
                ),
                new MisreportedContext(
                    1,
                    [
                        KeyValuePair.Create("key", "value"),
                        KeyValuePair.Create("key", "other"),
                    ]
                ),
                new MisreportedContext(1, many),
            }
        )
        {
            await Assert.ThrowsAsync<ArgumentException>("context", () =>
                r.Reset.RequestAsync(
                    "alice@example.com",
                    PasswordFixture.Network,
                    context
                )
            );
        }
        Assert.Equal(0, r.Mailer.Attempts);
        await using PrimitivesContext stored = r.Intents.CreateDbContext();
        Assert.Equal(0, await stored.Set<OneTimeIntentRecord>().CountAsync());
    }

    // The password changes after the link was spent and before the reset
    // writes: the write is refused and nothing is reported as reset.
    [Fact]
    public async Task APasswordSetBetweenTheConsumptionAndTheWriteWins()
    {
        var principals = new InterleavedPrincipals();
        await using var r = new ResetFixture(more: services =>
            services.AddSingleton<ISessionPrincipalSource>(principals)
        );
        principals.Inner = r.Principals;
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        principals.Before = () => r.F.SeedAsync();

        Assert.Equal(
            PasswordResetStatus.CredentialChanged,
            await r.Reset.CompleteAsync(
                Assert.Single(r.Mailer.Links).Token,
                NewPassword
            )
        );
        Assert.Equal(
            0,
            await r.F.AuditCountAsync("Authentication.PasswordReset")
        );
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await r.F.LoginAsync()).Status
        );
    }

    // Frozen time that moves while the mail is sent: past a positive minimum
    // the request records its overrun; at exactly the minimum or without a
    // minimum nothing.
    [Theory]
    [InlineData(50, 3)]
    [InlineData(2000, 2)]
    [InlineData(0, 7)]
    public async Task AResetRequestRecordsAnOverrunOnlyPastAPositiveMinimum(
        int minimum,
        int seconds
    )
    {
        var mailer = new ActingResetMailer();
        await using var r = new ResetFixture(
            options =>
                options.ResetMinimumDuration = TimeSpan.FromMilliseconds(
                    minimum
                ),
            services => services.AddSingleton<IPasswordResetMailer>(mailer)
        );
        await r.InitializeAsync();
        await r.F.SeedAsync();
        StrongAuthenticationTests.TestClock clock = r.F.Clock;
        clock.Timestamp = 0;
        mailer.Act = () => clock.Timestamp = seconds * clock.TimestampFrequency;
        var overruns = new ConcurrentQueue<double>();
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, meters) =>
            {
                if (
                    instrument.Meter.Name == "Tasselli.Authentication"
                    && instrument.Name == "tasselli.password_reset.overruns"
                )
                {
                    meters.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<double>(
            (_, value, _, _) => overruns.Enqueue(value)
        );
        listener.Start();

        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );

        Assert.Equal(1, mailer.Calls);
        Assert.Equal(
            minimum > 0 && seconds * 1000 > minimum,
            overruns.Contains(seconds * 1000d)
        );
    }

    public static TheoryData<Dictionary<string, string>> InvalidContexts() =>
        [
            Enumerable
                .Range(0, PasswordResetLink.MaximumContextEntries + 1)
                .ToDictionary(
                    i =>
                        "key"
                        + i.ToString(
                            System.Globalization.CultureInfo.InvariantCulture
                        ),
                    _ => "value"
                ),
            new() { [""] = "value" },
            new()
            {
                [
                    new string(
                        'k',
                        PasswordResetLink.MaximumContextKeyLength + 1
                    )
                ] = "value",
            },
            new()
            {
                ["key"] = new string(
                    'v',
                    PasswordResetLink.MaximumContextValueLength + 1
                ),
            },
            new() { ["key"] = null! },
        ];

    private static async Task<TimeSpan> TimeAsync(Func<Task> action)
    {
        var watch = Stopwatch.StartNew();
        await action();
        return watch.Elapsed;
    }

    private static TimeSpan Median(List<TimeSpan> values) =>
        values.Order().ElementAt(values.Count / 2);

    private sealed class ActingResetMailer : IPasswordResetMailer
    {
        private int _calls;

        public Action? Act { get; set; }

        public int Calls => Volatile.Read(ref _calls);

        public Task SendAsync(
            PasswordResetLink link,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            Act?.Invoke();
            return Task.CompletedTask;
        }
    }

    // Reports Count apart from what it enumerates.
    private sealed class MisreportedContext(
        int count,
        IReadOnlyList<KeyValuePair<string, string>> entries
    ) : IReadOnlyDictionary<string, string>
    {
        public int Count => count;

        public IEnumerable<string> Keys => entries.Select(entry => entry.Key);

        public IEnumerable<string> Values =>
            entries.Select(entry => entry.Value);

        public string this[string key] =>
            entries.First(entry => entry.Key == key).Value;

        public bool ContainsKey(string key) =>
            entries.Any(entry => entry.Key == key);

        public bool TryGetValue(
            string key,
            [System.Diagnostics.CodeAnalysis.MaybeNullWhen(false)]
                out string value
        )
        {
            value = entries.FirstOrDefault(entry => entry.Key == key).Value;
            return value is not null;
        }

        public IEnumerator<KeyValuePair<string, string>> GetEnumerator() =>
            entries.GetEnumerator();

        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() =>
            GetEnumerator();
    }

    // Runs Before once, then answers as Inner: a write that lands while the
    // reset resolves the principal.
    private sealed class InterleavedPrincipals : ISessionPrincipalSource
    {
        public SessionPrincipalSource? Inner { get; set; }

        public Func<Task>? Before { get; set; }

        public async Task<SessionPrincipal?> ResolveAsync(
            AuthenticationSubject subject,
            string applicationId,
            CancellationToken cancellationToken
        )
        {
            Func<Task>? before = Before;
            Before = null;
            if (before is not null)
            {
                await before();
            }
            return await Inner!.ResolveAsync(
                subject,
                applicationId,
                cancellationToken
            );
        }
    }
}
