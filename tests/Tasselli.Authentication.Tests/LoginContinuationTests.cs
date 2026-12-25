using System.Data.Common;
using System.Diagnostics.Metrics;
using System.Text;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Section 5.7: the login continuation store and LoginFlowService.
public sealed partial class LoginContinuationTests
{
    private const string RecoveryCode = "0123456789ABCDEF0123456789ABCDEF";

    private const StrongAuthenticationMethods TotpAndRecovery =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Recovery;

    [Fact]
    public Task StoreContractHoldsOnSqlite() => StoreContractAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task StoreContractHoldsOnPostgres() => StoreContractAsync(true);

    [Fact]
    public Task OidcRegistrationRedeemsOnceOnSqlite() =>
        OidcRegistrationAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task OidcRegistrationRedeemsOnceOnPostgres() =>
        OidcRegistrationAsync(true);

    [Fact]
    public Task PurgeDeletesABacklogInBatchesOnSqlite() =>
        PurgeInBatchesAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PurgeDeletesABacklogInBatchesOnPostgres() =>
        PurgeInBatchesAsync(true);

    [Fact]
    public async Task PurgeBatchSizeIsBounded()
    {
        await using var f = new PasswordFixture();
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
            {
                PurgeBatchSize = 0,
            }
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new ServiceCollection().AddTasselliLoginContinuationStore<PasswordContext>(
                1001
            )
        );
    }

    [Fact]
    public async Task TheRegistrationWithABatchSizeBuildsTheStoreWithIt()
    {
        await using var f = new PasswordFixture();
        await using ServiceProvider provider = new ServiceCollection()
            .AddSingleton<IDbContextFactory<PasswordContext>>(f.Factory)
            .AddSingleton(f.StateProtector)
            .AddTasselliLoginContinuationStore<PasswordContext>(7)
            .BuildServiceProvider();
        await using AsyncServiceScope scope = provider.CreateAsyncScope();

        Assert.Equal(
            7,
            Assert
                .IsType<EfLoginContinuationStore<PasswordContext>>(
                    scope.ServiceProvider.GetRequiredService<ILoginContinuationStore>()
                )
                .PurgeBatchSize
        );
    }

    [Fact]
    public async Task PurgeBatchSizeAcceptsOneAndOneThousand()
    {
        await using var f = new PasswordFixture();
        foreach (int size in new[] { 1, 1000 })
        {
            Assert.Equal(
                size,
                new EfLoginContinuationStore<PasswordContext>(
                    f.Factory,
                    f.StateProtector
                )
                {
                    PurgeBatchSize = size,
                }.PurgeBatchSize
            );
            await using ServiceProvider provider = new ServiceCollection()
                .AddSingleton<IDbContextFactory<PasswordContext>>(f.Factory)
                .AddSingleton(f.StateProtector)
                .AddTasselliLoginContinuationStore<PasswordContext>(size)
                .BuildServiceProvider();
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            Assert.Equal(
                size,
                Assert
                    .IsType<EfLoginContinuationStore<PasswordContext>>(
                        scope.ServiceProvider.GetRequiredService<ILoginContinuationStore>()
                    )
                    .PurgeBatchSize
            );
        }
    }

    [Fact]
    public async Task AContinuationIsConsumedOnlyBeforeItsExpiry()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation created = Continuation(f.Subject, now);
        await store.CreateAsync(created, default);
        Assert.NotNull(
            await store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-1",
                null,
                now,
                5,
                default
            )
        );

        foreach (
            (DateTimeOffset at, bool consumed) in new[]
            {
                (created.ExpiresAt, false),
                (created.ExpiresAt.AddTicks(-1), true),
            }
        )
        {
            Assert.Equal(
                consumed,
                await store.TryConsumeAsync(
                    created.Id,
                    "challenge-1",
                    new string('b', 64),
                    "proof-value",
                    now.AddMinutes(20),
                    at,
                    default
                )
            );
        }
    }

    [Fact]
    public async Task AReleaseNeedsTheCurrentVersion()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation created = Continuation(f.Subject, now);
        await store.CreateAsync(created, default);
        LoginContinuation reserved = (
            await store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-1",
                new string('a', 64),
                now,
                5,
                default
            )
        )!;

        Assert.False(
            await store.TryReleaseRequestAsync(created.Id, 0, default)
        );
        Assert.True(
            await store.TryReleaseRequestAsync(
                created.Id,
                reserved.Version,
                default
            )
        );
        Assert.Null(
            (await store.FindAsync(created.Id, default))!.ReserveRequestHash
        );
    }

    [Fact]
    public async Task PurgeKeepsARowExpiringOrHoldingAReceiptUntilTheCutoff()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation expiring = Continuation(f.Subject, now);
        await store.CreateAsync(expiring, default);
        LoginContinuation held = Continuation(f.Subject, now);
        await store.CreateAsync(held, default);
        Assert.NotNull(
            await store.TryReserveAttemptAsync(
                held.Id,
                0,
                "challenge-1",
                null,
                now,
                5,
                default
            )
        );
        DateTimeOffset receiptUntil = now.AddMinutes(20);
        Assert.True(
            await store.TryConsumeAsync(
                held.Id,
                "challenge-1",
                new string('b', 64),
                "proof-value",
                receiptUntil,
                now,
                default
            )
        );

        Assert.Equal(0, await store.PurgeAsync(expiring.ExpiresAt, default));
        Assert.Equal(
            1,
            await store.PurgeAsync(expiring.ExpiresAt.AddTicks(1), default)
        );
        Assert.Equal(0, await store.PurgeAsync(receiptUntil, default));
        Assert.Equal(
            1,
            await store.PurgeAsync(receiptUntil.AddTicks(1), default)
        );
    }

    [Fact]
    public async Task APurgeBatchShorterThanTheBatchSizeEndsThePurge()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var selects = new SelectCounter();
        var store = new EfLoginContinuationStore<PasswordContext>(
            new PasswordContextFactory(
                new DbContextOptionsBuilder<PasswordContext>()
                    .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                    .AddInterceptors(selects)
                    .Options
            ),
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        await store.CreateAsync(Continuation(f.Subject, now), default);

        int before = selects.Count;
        Assert.Equal(1, await store.PurgeAsync(now.AddMinutes(10), default));
        Assert.Equal(before + 1, selects.Count);
    }

    [Fact]
    public async Task APayloadOfExactlyTheLimitIsKeptAndOneMoreIsRefused()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation probe = Continuation(f.Subject, now) with
        {
            EmailLinkLogin = "a",
        };
        await store.CreateAsync(probe, default);
        int size = (await PayloadAsync(f, probe.Id)).Length;
        LoginContinuation limit = Continuation(f.Subject, now) with
        {
            EmailLinkLogin = new string('a', 1 + 8192 - size),
        };

        await store.CreateAsync(limit, default);
        Assert.Equal(8192, (await PayloadAsync(f, limit.Id)).Length);
        ArgumentException large = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                store.CreateAsync(
                    Continuation(f.Subject, now) with
                    {
                        EmailLinkLogin = limit.EmailLinkLogin + "a",
                    },
                    default
                )
        );
        Assert.StartsWith(
            "The login continuation is too large.",
            large.Message
        );
    }

    [Fact]
    public async Task AnUnusableContinuationIsRefusedBeforeAnyWrite()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation valid = Continuation(f.Subject, now);
        LoginContinuation[] invalid =
        [
            valid with
            {
                Id = Guid.Empty,
            },
            valid with
            {
                TokenHash = valid.TokenHash[..63],
            },
            valid with
            {
                BindingHash = valid.BindingHash[..63],
            },
            valid with
            {
                ConsumedAt = now,
            },
            valid with
            {
                Attempts = 1,
            },
            valid with
            {
                ExpiresAt = now,
            },
        ];

        foreach (LoginContinuation continuation in invalid)
        {
            ArgumentException error =
                await Assert.ThrowsAsync<ArgumentException>(() =>
                    store.CreateAsync(continuation, default)
                );
            Assert.Equal("continuation", error.ParamName);
        }
        ArgumentException large = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                store.CreateAsync(
                    valid with
                    {
                        EmailLinkLogin = new string('a', 9000),
                    },
                    default
                )
        );
        Assert.StartsWith(
            "The login continuation is too large.",
            large.Message
        );
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context.Set<LoginContinuationRecord>().CountAsync()
        );
    }

    [Fact]
    public async Task AContinuationRowMovedToAnotherAccountIsRefused()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        AuthenticationSubject other = new("cloud", TestUserIds.Of("user-2"));
        LoginContinuation mine = Continuation(f.Subject, now);
        await store.CreateAsync(mine, default);
        await store.CreateAsync(Continuation(other, now), default);
        string key = AuthenticationRules.SubjectKey(other);
        await using (PasswordContext context = f.Factory.CreateDbContext())
        {
            await context
                .Set<LoginContinuationRecord>()
                .Where(row => row.Id == mine.Id)
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(row => row.AccountKey, key)
                );
        }

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                store.FindAsync(mine.Id, default)
            );
        Assert.Equal("Login continuation state is invalid.", error.Message);
    }

    [Fact]
    public async Task AMalformedRequestDigestReservesAndConsumesNothing()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation created = Continuation(f.Subject, now);
        await store.CreateAsync(created, default);

        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-1",
                new string('a', 63),
                now,
                5,
                default
            )
        );
        Assert.Equal(0, (await store.FindAsync(created.Id, default))!.Attempts);
        Assert.NotNull(
            await store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-1",
                null,
                now,
                5,
                default
            )
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            store.TryConsumeAsync(
                created.Id,
                "challenge-1",
                new string('b', 63),
                "proof-value",
                now.AddSeconds(30),
                now,
                default
            )
        );
        Assert.Null((await store.FindAsync(created.Id, default))!.ConsumedAt);
    }

    [Fact]
    public async Task PrimaryOnlyPasswordLoginSignsInWithOneProof()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();

        PasswordLoginResult result = await VerifyAsync(f, client);
        LoginStep step = await h.Flow.StartAsync(result, Start(client));

        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.Null(result.Proof);
        Assert.NotNull(result.Epoch);
        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Equal(
            AuthenticationAssurance.Primary,
            step.Grant!.Session.Authentication.Assurance
        );
        // The flow minted the only proof and the session spent it.
        Assert.Empty((await f.AccountAsync()).Completions);
        PostLoginContext hook = Assert.Single(h.Hook.Calls);
        Assert.Equal(LoginMethods.Password, hook.Method);
        Assert.False(hook.SecondFactor);
    }

    [Fact]
    public async Task SecondFactorSignsInAndALostResponseReplaysTheSameSession()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep first = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        Assert.Equal(LoginStepStatus.SecondFactorRequired, first.Status);
        Assert.Equal(TotpAndRecovery, first.Methods);
        LoginStart start = Start(client);

        LoginStep signedIn = await h.Flow.CompleteSecondFactorAsync(
            first.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );
        LoginStep retried = await h.Flow.CompleteSecondFactorAsync(
            first.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );

        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            signedIn.Grant!.Session.Authentication.Assurance
        );
        Assert.Equal(signedIn.Grant.Session.Id, retried.Grant!.Session.Id);
        Assert.True(retried.Grant.Replayed);
        PostLoginContext hook = Assert.Single(h.Hook.Calls);
        Assert.True(hook.SecondFactor);
        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                first.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
    }

    [Fact]
    public async Task ADeferredFinishReplaysTheSameSessionAfterALostResponse()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(AuthenticationRules.Empty(f.Subject)),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );
        LoginStart start = Start(client) with { Persistent = false };

        LoginStep first = await h.Flow.FinishAsync(token, start);
        LoginStep retried = await h.Flow.FinishAsync(token, start);

        Assert.Equal(LoginStepStatus.SignedIn, first.Status);
        Assert.Equal(token, first.Continuation);
        Assert.False(first.Grant!.Session.Persistent);
        Assert.Equal(first.Grant.Session.Id, retried.Grant!.Session.Id);
        Assert.Equal(
            LoginMethods.ExternalProvider,
            Assert.Single(h.Hook.Calls).Method
        );
        await AssertInvalidProofAsync(() =>
            h.Flow.FinishAsync(token, Start(client))
        );
    }

    [Fact]
    public async Task AContinuationIsStoredWithoutTheAddressOfItsResolution()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        var resolution = new AccountResolution(
            f.Subject,
            AccountResolutionStatus.Blocked
        )
        {
            Reason = "suspended",
        };

        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(AuthenticationRules.Empty(f.Subject)),
            AuthenticationRules.Hash(PasswordFixture.NewClient().Binding),
            null,
            resolution with
            {
                Address = "stored@example.com",
            }
        );

        LoginContinuation stored = await h.FindAsync(token);
        Assert.DoesNotContain(
            "stored@example.com",
            await PayloadAsync(f, stored.Id)
        );
        Assert.Equal(resolution, stored.Resolution);
    }

    [Fact]
    public async Task AProductContextIsMeasuredInTheFormItIsStored()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        // 2 UTF-8 bytes each raw, 6 characters each once escaped.
        using var near = JsonDocument.Parse(
            "{\"nota\":\"" + new string('à', 600) + "\"}"
        );
        using var over = JsonDocument.Parse(
            "{\"nota\":\"" + new string('à', 700) + "\"}"
        );
        Assert.True(
            Encoding.UTF8.GetByteCount(over.RootElement.GetRawText()) < 4096
        );

        Assert.Equal(
            "Authentication.InvalidInput",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    LoginFlowService.CheckStart(
                        Start(client) with
                        {
                            ProductContext = over.RootElement.Clone(),
                        }
                    )
                )
                .Code
        );
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client) with
            {
                ProductContext = near.RootElement.Clone(),
            }
        );
        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Equal(
            600,
            Assert
                .Single(h.Hook.Calls)
                .ProductContext!.Value.GetProperty("nota")
                .GetString()!
                .Length
        );
    }

    [Fact]
    public void AProductContextOfExactlyTheLimitIsAcceptedAndOneByteMoreRefused()
    {
        SessionClient client = PasswordFixture.NewClient();

        foreach (
            (int length, bool accepted) in new[] { (4088, true), (4089, false) }
        )
        {
            using var document = JsonDocument.Parse(
                "{\"p\":\"" + new string('p', length) + "\"}"
            );
            Assert.Equal(
                accepted ? 4096 : 4097,
                Encoding.UTF8.GetByteCount(
                    JsonSerializer.Serialize(document.RootElement)
                )
            );
            LoginStart start = Start(client) with
            {
                ProductContext = document.RootElement.Clone(),
            };
            if (accepted)
            {
                LoginFlowService.CheckStart(start);
            }
            else
            {
                Assert.Equal(
                    "Authentication.InvalidInput",
                    Assert
                        .Throws<StrongAuthenticationException>(() =>
                            LoginFlowService.CheckStart(start)
                        )
                        .Code
                );
            }
        }
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, false)]
    public async Task ADeferredFinishReplaysOnlyBeforeItsReceiptEnds(
        long ticks,
        bool replayed
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(AuthenticationRules.Empty(f.Subject)),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );
        LoginStart start = Start(client);
        LoginStep first = await h.Flow.FinishAsync(token, start);
        DateTimeOffset until = (await h.FindAsync(token)).ReceiptUntil!.Value;
        f.Clock.Advance(
            until - f.Clock.GetUtcNow() + TimeSpan.FromTicks(ticks)
        );

        if (replayed)
        {
            LoginStep retried = await h.Flow.FinishAsync(token, start);
            Assert.Equal(first.Grant!.Session.Id, retried.Grant!.Session.Id);
        }
        else
        {
            await AssertInvalidProofAsync(() =>
                h.Flow.FinishAsync(token, start)
            );
        }
    }

    [Theory]
    [InlineData(-1, true)]
    [InlineData(0, false)]
    public async Task AContinuationIsRefusedFromTheInstantItExpires(
        long ticks,
        bool open
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        DateTimeOffset expires = (
            await h.FindAsync(step.Continuation!)
        ).ExpiresAt;
        f.Clock.Advance(
            expires - f.Clock.GetUtcNow() + TimeSpan.FromTicks(ticks)
        );

        if (open)
        {
            Assert.Equal(
                LoginStepStatus.SecondFactorRequired,
                (
                    await h.Flow.FinishAsync(step.Continuation!, Start(client))
                ).Status
            );
        }
        else
        {
            await AssertInvalidProofAsync(() =>
                h.Flow.FinishAsync(step.Continuation!, Start(client))
            );
        }
    }

    [Fact]
    public async Task BlockedAndActiveSubjectsGetTheSameOfferFromAHostProvider()
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await FixtureAsync(services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        resolver.Set(
            "alice@example.com",
            new(f.Subject, AccountResolutionStatus.Active)
        );
        await SeedFactorsAsync(f);
        var facts = new IdentityFactsSource();
        facts.Principals[f.Subject] = new(f.Subject, ["member"]);
        // The options allow recovery sessions; the product does not.
        var provider = new NoRecoveryPolicy();
        AuthenticationPolicyEvaluator? evaluator = null;
        Harness h = new(
            f,
            authority: new TasselliAuthority(() => evaluator!),
            evaluator: identity =>
                evaluator = new(
                    facts,
                    f.Store,
                    Options.Create(identity),
                    f.Services.GetRequiredService<
                        IOptions<StrongAuthenticationOptions>
                    >(),
                    Options.Create(
                        new InteractiveSessionOptions
                        {
                            Authority = "cloud",
                            ApplicationId = "test-product",
                        }
                    ),
                    f.Clock,
                    provider
                )
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep active = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        resolver.Set(
            "alice@example.com",
            new(f.Subject, AccountResolutionStatus.Blocked)
        );
        // The product has no facts for the blocked subject.
        facts.Principals.Remove(f.Subject);
        LoginStep blocked = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );

        Assert.Equal(StrongAuthenticationMethods.Totp, active.Methods);
        Assert.Equal(active.Methods, blocked.Methods);
    }

    [Fact]
    public async Task AWrongCodeFreesTheRequestIdForTheCorrectOne()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        LoginStart start = Start(client);

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Wrong(f, secret),
                start
            )
        );
        LoginStep signedIn = await h.Flow.CompleteSecondFactorAsync(
            step.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );

        Assert.Equal(LoginStepStatus.SignedIn, signedIn.Status);
        Assert.Equal(2, (await h.FindAsync(step.Continuation!)).Attempts);
    }

    [Fact]
    public async Task ALostReserveGivesItsLimiterAttemptsBack()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store, configure: options =>
            options.SecondFactorSubjectLimits = [
                new(TimeSpan.FromMinutes(15), 1),
            ]
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        store.LoseNext = true;

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );

        Assert.Equal(
            LoginStepStatus.SignedIn,
            (
                await h.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(f, secret),
                    Start(client)
                )
            ).Status
        );
    }

    [Fact]
    public async Task APublicVerifyProofIsSpentInsteadOfLeftBehind()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult result = await f.LoginAsync(client: client);
        Assert.NotNull(result.Proof);

        LoginStep step = await h.Flow.StartAsync(result, Start(client));

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task ConcurrentDeferredFinishesNeedingAFactorLeaveOneContinuation()
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(await f.AccountAsync()),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );
        store.AfterReserve = () =>
            AssertInvalidProofAsync(() =>
                h.Flow.FinishAsync(token, Start(client))
            );

        LoginStep step = await h.Flow.FinishAsync(token, Start(client));

        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.NotEqual(token, step.Continuation);
        Assert.Null(store.AfterReserve);
    }

    [Theory]
    [InlineData("reset", LoginMethods.Password)]
    [InlineData("set", LoginMethods.Password)]
    [InlineData("factor", LoginMethods.Password)]
    [InlineData("invalidate", LoginMethods.Password)]
    [InlineData("reset", LoginMethods.ExternalProvider)]
    [InlineData("factor", LoginMethods.ExternalProvider)]
    [InlineData("set", LoginMethods.EmailLink)]
    [InlineData("invalidate", LoginMethods.EmailLink)]
    public async Task ASecurityWriteAfterThePrimaryEndsTheLogin(
        string write,
        LoginMethods primary
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step =
            primary == LoginMethods.Password
                ? await h.Flow.StartAsync(
                    await VerifyAsync(f, client),
                    Start(client)
                )
                : await h.Flow.StartAsync(
                    f.Subject,
                    primary,
                    f.Clock.GetUtcNow(),
                    Epoch(await f.AccountAsync()),
                    Start(client)
                );
        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);

        await WriteAsync(f, write);

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
        Assert.Empty((await f.AccountAsync()).Completions);
        Assert.NotNull((await h.FindAsync(step.Continuation!)).ConsumedAt);
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task AWriteBetweenTheEpochCheckAndTheChallengeStampIsCaught()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        var spy = new ReadSpy(f.Store);
        Harness h = new(f, accounts: spy);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        // The first read is the flow's epoch check; the second is the one
        // that stamps the challenge.
        spy.Arm(2, () => WriteAsync(f, "set"));

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
        Assert.True(spy.Ran);
        Assert.Empty((await f.AccountAsync()).Completions);
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task AForeignClientSpendsNoAttemptAndFiveWrongCodesEndTheContinuation()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(PasswordFixture.NewClient())
            )
        );
        Assert.Equal(0, (await h.FindAsync(step.Continuation!)).Attempts);
        for (int attempt = 0; attempt < 5; attempt++)
        {
            await AssertInvalidProofAsync(() =>
                h.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Wrong(f, secret),
                    Start(client, network: null)
                )
            );
        }
        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client, network: null)
            )
        );
        Assert.Equal(5, (await h.FindAsync(step.Continuation!)).Attempts);
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task PairAndSubjectLimitsStopGuessingAndASuccessGivesItsAttemptBack()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness pair = new(f, configure: options =>
            options.SecondFactorPairLimit = new(TimeSpan.FromMinutes(15), 2)
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await pair.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        for (int attempt = 0; attempt < 2; attempt++)
        {
            await AssertInvalidProofAsync(() =>
                pair.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Wrong(f, secret),
                    Start(client)
                )
            );
        }
        StrongAuthenticationException throttled =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                pair.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(f, secret),
                    Start(client)
                )
            );
        Assert.Equal("Authentication.AttemptsExceeded", throttled.Code);
        Assert.NotNull(throttled.RetryAfterSeconds);

        // One subject attempt per window: two logins in a row still pass,
        // because each success gives its attempt back. The guesses above
        // leave the window first.
        f.Clock.Advance(TimeSpan.FromMinutes(16));
        Harness subject = new(f, configure: options =>
            options.SecondFactorSubjectLimits = [
                new(TimeSpan.FromMinutes(15), 1),
            ]
        );
        for (int login = 0; login < 2; login++)
        {
            f.Clock.Advance();
            SessionClient next = PasswordFixture.NewClient();
            LoginStep started = await subject.Flow.StartAsync(
                await VerifyAsync(f, next),
                Start(next, network: null)
            );
            Assert.Equal(
                LoginStepStatus.SignedIn,
                (
                    await subject.Flow.CompleteSecondFactorAsync(
                        started.Continuation!,
                        StrongAuthenticationMethods.Totp,
                        Code(f, secret),
                        Start(next, network: null)
                    )
                ).Status
            );
        }
        f.Clock.Advance();
        SessionClient last = PasswordFixture.NewClient();
        LoginStep guessed = await subject.Flow.StartAsync(
            await VerifyAsync(f, last),
            Start(last, network: null)
        );
        await AssertInvalidProofAsync(() =>
            subject.Flow.CompleteSecondFactorAsync(
                guessed.Continuation!,
                StrongAuthenticationMethods.Totp,
                Wrong(f, secret),
                Start(last, network: null)
            )
        );
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    subject.Flow.CompleteSecondFactorAsync(
                        guessed.Continuation!,
                        StrongAuthenticationMethods.Totp,
                        Code(f, secret),
                        Start(last, network: null)
                    )
                )
            ).Code
        );
    }

    [Fact]
    public async Task BlockedSubjectWithTotpGets403OnlyAfterTheTotp()
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await FixtureAsync(services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        resolver.Set(
            "alice@example.com",
            new(f.Subject, AccountResolutionStatus.Active)
        );
        string secret = await SeedFactorsAsync(f);
        resolver.Set(
            "alice@example.com",
            new(f.Subject, AccountResolutionStatus.Blocked)
            {
                Reason = "account.suspended",
            }
        );
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult result = await VerifyAsync(f, client);
        Assert.Equal(PasswordLoginStatus.Blocked, result.Status);
        Assert.True(result.HasSecondFactor);

        LoginStep step = await h.Flow.StartAsync(result, Start(client));

        // Indistinguishable from an active subject until the factor.
        Assert.Equal(LoginStepStatus.SecondFactorRequired, step.Status);
        Assert.Equal(TotpAndRecovery, step.Methods);
        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Wrong(f, secret),
                Start(client)
            )
        );
        StrongAuthenticationException blocked =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(f, secret),
                    Start(client)
                )
            );
        Assert.Equal("Authentication.AccountBlocked", blocked.Code);
        Assert.Equal(
            "account.suspended",
            Assert.IsType<AccountBlockedError>(blocked.ClientError).Reason
        );
        AuthenticationAccount account = await f.AccountAsync();
        Assert.Empty(account.Completions);
        Assert.Equal(Step(f), account.Totp!.LastAcceptedStep);
        Assert.NotNull((await h.FindAsync(step.Continuation!)).ConsumedAt);
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task BlockedSubjectWithoutAFactorIsAnsweredAfterThePassword()
    {
        var resolver = new BlockingResolver();
        await using PasswordFixture f = await FixtureAsync(services =>
            services.AddSingleton<IAuthenticationAccountResolver>(resolver)
        );
        resolver.Set(
            "alice@example.com",
            new(f.Subject, AccountResolutionStatus.Blocked)
        );
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        PasswordLoginResult result = await VerifyAsync(f, client);

        StrongAuthenticationException blocked =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Flow.StartAsync(result, Start(client))
            );

        Assert.Equal("Authentication.AccountBlocked", blocked.Code);
        Assert.Null(
            Assert.IsType<AccountBlockedError>(blocked.ClientError).Reason
        );
    }

    [Fact]
    public async Task ADoubleSubmitWithOneRequestIdAnswersConflictThenReplays()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        LoginStart start = Start(client);
        StrongAuthenticationException? second = null;
        store.AfterReserve = async () =>
            second = await Assert.ThrowsAsync<StrongAuthenticationException>(
                () =>
                    h.Flow.CompleteSecondFactorAsync(
                        step.Continuation!,
                        StrongAuthenticationMethods.Totp,
                        Code(f, secret),
                        start
                    )
            );

        LoginStep first = await h.Flow.CompleteSecondFactorAsync(
            step.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );

        Assert.Equal("Authentication.Conflict", second!.Code);
        LoginStep retried = await h.Flow.CompleteSecondFactorAsync(
            step.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );
        Assert.Equal(first.Grant!.Session.Id, retried.Grant!.Session.Id);
        Assert.Single(h.Hook.Calls);
    }

    [Fact]
    public async Task ConcurrentCallsWithDifferentRequestIdsLeaveOneWinner()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        LoginStep? later = null;
        store.AfterReserve = async () =>
            later = await h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            );

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );

        Assert.Equal(LoginStepStatus.SignedIn, later!.Status);
        Assert.Single(h.Hook.Calls);
    }

    [Fact]
    public async Task ContinuationLifetimeIsClampedToStepUpMaximumAge()
    {
        Assert.True(
            new TasselliIdentityOptions
            {
                StepUpMaximumAge = TimeSpan.FromSeconds(30),
            }.IsValid()
        );
        Assert.False(
            new TasselliIdentityOptions
            {
                ContinuationLifetime = TimeSpan.FromSeconds(29),
            }.IsValid()
        );
        Assert.False(
            new TasselliIdentityOptions
            {
                ContinuationLifetime = TimeSpan.FromMinutes(16),
            }.IsValid()
        );
        Assert.True(
            new TasselliIdentityOptions
            {
                ContinuationLifetime = TimeSpan.FromMinutes(15),
            }.IsValid()
        );
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f, configure: options =>
            options.StepUpMaximumAge = TimeSpan.FromSeconds(30)
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        LoginContinuation stored = await h.FindAsync(step.Continuation!);

        Assert.Equal(
            TimeSpan.FromSeconds(30),
            stored.ExpiresAt - stored.CreatedAt
        );
        f.Clock.Advance(TimeSpan.FromSeconds(31));
        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
    }

    [Fact]
    public async Task TheFlowNamesAMissingContinuationStore()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f, missing: true);
        SessionClient client = PasswordFixture.NewClient();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(async () =>
                await h.Flow.StartAsync(
                    await VerifyAsync(f, client),
                    Start(client)
                )
            );

        Assert.Contains("ILoginContinuationStore", error.Message);
    }

    [Fact]
    public async Task MalformedInputIsRefusedBeforeTheStoreIsRead()
    {
        await using PasswordFixture f = await FixtureAsync();
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        var invalid = new LoginStart(client, "short");

        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.FinishAsync("malformed", invalid)
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.CompleteSecondFactorAsync(
                "malformed",
                StrongAuthenticationMethods.Totp,
                "123456",
                invalid
            )
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.CompletePasskeySecondFactorAsync(
                "malformed",
                "challenge",
                "{}",
                invalid
            )
        );
        await AssertErrorAsync("Authentication.MethodUnavailable", () =>
            h.Flow.CompleteSecondFactorAsync(
                "malformed",
                StrongAuthenticationMethods.Passkey,
                "123456",
                Start(client)
            )
        );
        await AssertInvalidProofAsync(() =>
            h.Flow.FinishAsync("malformed", Start(client))
        );
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync("malformed", client, default)
        );

        Assert.Equal(0, store.Finds);
    }

    [Fact]
    public async Task APrimaryOutsideTheLoginRulesIsInvalidInput()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginEpoch epoch = Epoch(await f.AccountAsync());
        string binding = AuthenticationRules.Hash(client.Binding);
        using var array = JsonDocument.Parse("[]");

        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartDeferredAsync(
                f.Subject,
                LoginMethods.Passkey,
                now,
                epoch,
                binding,
                null,
                new(f.Subject, AccountResolutionStatus.Active)
            )
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartDeferredAsync(
                f.Subject,
                LoginMethods.ExternalProvider,
                now,
                epoch,
                binding,
                null,
                new(
                    new("cloud", TestUserIds.Of("user-2")),
                    AccountResolutionStatus.Active
                )
            )
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartAsync(
                f.Subject,
                LoginMethods.Passkey,
                now,
                epoch,
                Start(client)
            )
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartAsync(
                f.Subject,
                LoginMethods.Password,
                now,
                epoch,
                Start(client) with
                {
                    ProductContext = array.RootElement.Clone(),
                }
            )
        );

        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task ADeferredStartRefusesAnUndefinedResolutionStatus()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();

        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartDeferredAsync(
                f.Subject,
                LoginMethods.ExternalProvider,
                f.Clock.GetUtcNow(),
                Epoch(AuthenticationRules.Empty(f.Subject)),
                AuthenticationRules.Hash(client.Binding),
                null,
                new(f.Subject, (AccountResolutionStatus)99)
            )
        );

        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task ALoginNoEnrolledFactorCanMeetIsUnavailable()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        Harness h = new(f);

        await AssertErrorAsync("Authentication.MethodUnavailable", () =>
            h.Flow.StartAsync(
                f.Subject,
                LoginMethods.Password,
                f.Clock.GetUtcNow(),
                Epoch(AuthenticationRules.Empty(f.Subject)),
                Start(PasswordFixture.NewClient())
            )
        );
    }

    [Fact]
    public async Task APasskeySecondFactorIsUnavailableWhereNotOfferedAndALostResponseReplays()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        LoginStart start = Start(client);

        await AssertErrorAsync("Authentication.MethodUnavailable", () =>
            h.Flow.CompletePasskeySecondFactorAsync(
                step.Continuation!,
                "challenge",
                "{}",
                start
            )
        );
        LoginStep signedIn = await h.Flow.CompleteSecondFactorAsync(
            step.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            start
        );
        LoginStep replayed = await h.Flow.CompletePasskeySecondFactorAsync(
            step.Continuation!,
            "challenge",
            "{}",
            start
        );

        Assert.Equal(signedIn.Grant!.Session.Id, replayed.Grant!.Session.Id);
        Assert.True(replayed.Grant.Replayed);
    }

    [Theory]
    [InlineData("expired")]
    [InlineData("set")]
    public async Task AnExpiredOrStaleContinuationIsRefusedBeforeItsMethods(
        string change
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        await SeedFactorsAsync(f);
        Harness h = new(f, configure: options =>
            options.StepUpMaximumAge = TimeSpan.FromSeconds(30)
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        if (change == "expired")
        {
            f.Clock.Advance(TimeSpan.FromSeconds(31));
        }
        else
        {
            await WriteAsync(f, change);
        }

        await AssertInvalidProofAsync(() =>
            h.Flow.CompletePasskeySecondFactorAsync(
                step.Continuation!,
                "challenge",
                "{}",
                Start(client)
            )
        );
    }

    [Fact]
    public async Task ASecondFactorTheContinuationDidNotOfferIsUnavailable()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(await f.AccountAsync()),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );

        await AssertErrorAsync("Authentication.MethodUnavailable", () =>
            h.Flow.CompleteSecondFactorAsync(
                token,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task APasskeyBeginNotOfferedTakesNoAttempt()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(f, configure: options =>
            options.SecondFactorSubjectLimits = [
                new(TimeSpan.FromMinutes(15), 1),
            ]
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );

        await AssertErrorAsync("Authentication.MethodUnavailable", () =>
            h.Flow.BeginPasskeySecondFactorAsync(
                step.Continuation!,
                client,
                PasswordFixture.Network
            )
        );

        Assert.Equal(
            LoginStepStatus.SignedIn,
            (
                await h.Flow.CompleteSecondFactorAsync(
                    step.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(f, secret),
                    Start(client)
                )
            ).Status
        );
    }

    // A second finish entering while the first holds the reserve: the same
    // requestId is a double submit, another one a spent continuation.
    [Theory]
    [InlineData(true, true, "Authentication.Conflict")]
    [InlineData(false, true, "Authentication.Conflict")]
    [InlineData(false, false, "Authentication.InvalidProof")]
    public async Task ADeferredFinishEnteringDuringAnotherIsRefused(
        bool factor,
        bool sameRequest,
        string code
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        if (factor)
        {
            await SeedFactorsAsync(f);
        }
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(
                factor
                    ? await f.AccountAsync()
                    : AuthenticationRules.Empty(f.Subject)
            ),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );
        LoginStart start = Start(client);
        store.AfterReserve = () =>
            AssertErrorAsync(code, () =>
                h.Flow.FinishAsync(token, sameRequest ? start : Start(client))
            );

        LoginStep step = await h.Flow.FinishAsync(token, start);

        Assert.Equal(
            factor
                ? LoginStepStatus.SecondFactorRequired
                : LoginStepStatus.SignedIn,
            step.Status
        );
        Assert.Null(store.AfterReserve);
    }

    // The same requestId stays in flight for VerificationLifetime after its
    // reserve; from then on the finish meets the taken challenge instead.
    [Theory]
    [InlineData(-1, "Authentication.Conflict")]
    [InlineData(0, "Authentication.InvalidProof")]
    public async Task ARequestStaysInFlightForTheVerificationLifetime(
        long ticks,
        string code
    )
    {
        await using PasswordFixture f = await FixtureAsync();
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        string token = await h.Flow.StartDeferredAsync(
            f.Subject,
            LoginMethods.ExternalProvider,
            f.Clock.GetUtcNow(),
            Epoch(AuthenticationRules.Empty(f.Subject)),
            AuthenticationRules.Hash(client.Binding),
            null,
            new(f.Subject, AccountResolutionStatus.Active)
        );
        TimeSpan lifetime = f
            .Services.GetRequiredService<
                IOptions<StrongAuthenticationOptions>
            >()
            .Value.VerificationLifetime;
        LoginStart start = Start(client);
        StrongAuthenticationException? second = null;
        store.AfterReserve = async () =>
        {
            f.Clock.Advance(lifetime + TimeSpan.FromTicks(ticks));
            second = await Assert.ThrowsAsync<StrongAuthenticationException>(
                () =>
                    h.Flow.FinishAsync(token, start)
            );
        };

        LoginStep first = await h.Flow.FinishAsync(token, start);

        Assert.Equal(LoginStepStatus.SignedIn, first.Status);
        Assert.Equal(code, second!.Code);
    }

    [Fact]
    public async Task ALostConsumeIsInvalidProof()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        var store = new ReserveSpy(
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
        );
        Harness h = new(f, store);
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        store.LoseConsume = true;

        await AssertInvalidProofAsync(() =>
            h.Flow.CompleteSecondFactorAsync(
                step.Continuation!,
                StrongAuthenticationMethods.Totp,
                Code(f, secret),
                Start(client)
            )
        );
        Assert.Empty(h.Hook.Calls);
    }

    [Fact]
    public async Task AFailedReleaseIsCountedAndTheLoginSignsIn()
    {
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meters) =>
        {
            if (
                instrument is
                {
                    Meter.Name: "Tasselli.Authentication",
                    Name: "tasselli.login_flow.release_failures",
                }
            )
            {
                meters.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref failures, value)
        );
        listener.Start();
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        Harness h = new(
            f,
            limiter: new FailingRelease(
                f.Services.GetRequiredService<IAuthenticationAttemptLimiter>()
            )
        );
        SessionClient client = PasswordFixture.NewClient();
        LoginStep step = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );

        LoginStep signedIn = await h.Flow.CompleteSecondFactorAsync(
            step.Continuation!,
            StrongAuthenticationMethods.Totp,
            Code(f, secret),
            Start(client)
        );

        Assert.Equal(LoginStepStatus.SignedIn, signedIn.Status);
        Assert.Equal(1, Interlocked.Read(ref failures));
    }

    [Fact]
    public async Task ARegistrationWithABadBindingOrAnAgedProviderLoginIsInvalidInput()
    {
        await using PasswordFixture f = await FixtureAsync();
        Harness h = new(f);
        DateTimeOffset now = f.Clock.GetUtcNow();
        static OidcExternalIdentity Identity(DateTimeOffset verifiedAt) =>
            new(
                "test-provider",
                "https://issuer.example.test",
                "external-subject",
                "owner@example.test",
                false,
                verifiedAt,
                null
            );

        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartRegistrationAsync(Identity(now), "short", default)
        );
        await AssertErrorAsync("Authentication.InvalidInput", () =>
            h.Flow.StartRegistrationAsync(
                Identity(now - new TasselliIdentityOptions().StepUpMaximumAge),
                AuthenticationRules.Hash(PasswordFixture.NewClient().Binding),
                default
            )
        );
    }

    private static async Task StoreContractAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        );
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation created = Continuation(f.Subject, now);
        // No account row yet: the store inserts one for the foreign key.
        await store.CreateAsync(created, default);
        LoginContinuation found = (await store.FindAsync(created.Id, default))!;
        Assert.Equal(created.Subject, found.Subject);
        Assert.Equal(created.Epoch, found.Epoch);
        Assert.Equal(0, found.Version);

        LoginContinuation reserved = (
            await store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-1",
                new string('a', 64),
                now,
                5,
                default
            )
        )!;
        Assert.Equal(1, reserved.Attempts);
        Assert.Equal(new string('a', 64), reserved.ReserveRequestHash);
        Assert.Null(
            await store.TryReserveAttemptAsync(
                created.Id,
                0,
                "challenge-2",
                null,
                now,
                5,
                default
            )
        );

        bool[] consumed = await Task.WhenAll(
            Enumerable
                .Range(0, 20)
                .Select(_ =>
                    Task.Run(() =>
                        store.TryConsumeAsync(
                            created.Id,
                            "challenge-1",
                            new string('b', 64),
                            "proof-value",
                            now.AddSeconds(30),
                            now,
                            default
                        )
                    )
                )
        );
        Assert.Single(consumed, value => value);
        LoginContinuation spent = (await store.FindAsync(created.Id, default))!;
        Assert.Equal("proof-value", spent.ReceiptProof);
        Assert.Equal(new string('b', 64), spent.ReceiptRequestHash);

        LoginContinuation other = Continuation(f.Subject, now);
        await store.CreateAsync(other, default);
        await store.DiscardAsync(other.Id, now, default);
        await store.DiscardAsync(other.Id, now, default);
        Assert.NotNull((await store.FindAsync(other.Id, default))!.ConsumedAt);
        Assert.False(
            await store.TryConsumeAsync(
                other.Id,
                "primary",
                new string('b', 64),
                "proof-value",
                now.AddSeconds(30),
                now,
                default
            )
        );

        LoginContinuation expired = Continuation(f.Subject, now);
        await store.CreateAsync(expired, default);
        Assert.Null(
            await store.TryReserveAttemptAsync(
                expired.Id,
                0,
                "challenge-1",
                null,
                expired.ExpiresAt,
                5,
                default
            )
        );
        Assert.Equal(3, await store.PurgeAsync(now.AddMinutes(10), default));
        Assert.Null(await store.FindAsync(expired.Id, default));

        LoginContinuation cascaded = Continuation(f.Subject, now);
        await store.CreateAsync(cascaded, default);
        await using PasswordContext context = f.Factory.CreateDbContext();
        await context.Set<AuthenticationAccountRecord>().ExecuteDeleteAsync();
        Assert.Equal(
            0,
            await context.Set<LoginContinuationRecord>().CountAsync()
        );
    }

    // Registration handles share the continuation table: one placeholder
    // account row for all of them, one winner among concurrent redeems, and
    // the login flow never opens a handle as a continuation.
    private static async Task OidcRegistrationAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        var h = new Harness(f, configure: options =>
            options.OidcRegistrationLifetime = TimeSpan.FromMinutes(3)
        );
        SessionClient client = PasswordFixture.NewClient();
        string binding = AuthenticationRules.Hash(client.Binding);
        var identity = new OidcExternalIdentity(
            "test-provider",
            "https://issuer.example.test",
            "external-subject",
            "owner@example.test",
            false,
            f.Clock.GetUtcNow(),
            null
        )
        {
            DisplayName = "Owner Example",
        };
        (string handle, DateTimeOffset expires) =
            await h.Flow.StartRegistrationAsync(identity, binding, default);
        Assert.Equal(f.Clock.GetUtcNow().AddMinutes(3), expires);
        (string second, _) = await h.Flow.StartRegistrationAsync(
            identity,
            binding,
            default
        );
        await using (PasswordContext context = f.Factory.CreateDbContext())
        {
            Assert.Equal(
                1,
                await context.Set<AuthenticationAccountRecord>().CountAsync()
            );
        }

        // Another client context spends nothing; a handle is no
        // continuation token.
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync(
                handle,
                PasswordFixture.NewClient(),
                default
            )
        );
        await AssertInvalidProofAsync(() =>
            h.Flow.FinishAsync(handle, Start(client))
        );

        Task<OidcExternalIdentity>[] redeems =
        [
            .. Enumerable
                .Range(0, 10)
                .Select(_ =>
                    Task.Run(() =>
                        h.Flow.RedeemRegistrationAsync(handle, client, default)
                    )
                ),
        ];
        try
        {
            await Task.WhenAll(redeems);
        }
        catch (StrongAuthenticationException) { }
        OidcExternalIdentity redeemed = await Assert.Single(redeems, task =>
            task.IsCompletedSuccessfully
        );
        Assert.Equal(identity, redeemed);
        Assert.False(redeemed.EmailVerified);
        Assert.All(redeems.Where(task => !task.IsCompletedSuccessfully), task =>
            Assert.Equal(
                "Authentication.InvalidProof",
                Assert
                    .IsType<StrongAuthenticationException>(
                        task.Exception!.InnerException
                    )
                    .Code
            )
        );
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync(handle, client, default)
        );

        f.Clock.Advance(TimeSpan.FromMinutes(3));
        await AssertInvalidProofAsync(() =>
            h.Flow.RedeemRegistrationAsync(second, client, default)
        );
    }

    private static async Task PurgeInBatchesAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
        var store = new EfLoginContinuationStore<PasswordContext>(
            f.Factory,
            f.StateProtector
        )
        {
            PurgeBatchSize = 2,
        };
        DateTimeOffset now = f.Clock.GetUtcNow();
        for (int i = 0; i < 5; i++)
        {
            await store.CreateAsync(Continuation(f.Subject, now), default);
        }
        var receipts = new Guid[2];
        for (int i = 0; i < receipts.Length; i++)
        {
            LoginContinuation held = Continuation(f.Subject, now);
            await store.CreateAsync(held, default);
            Assert.NotNull(
                await store.TryReserveAttemptAsync(
                    held.Id,
                    0,
                    "challenge-1",
                    null,
                    now,
                    5,
                    default
                )
            );
            Assert.True(
                await store.TryConsumeAsync(
                    held.Id,
                    "challenge-1",
                    new string('b', 64),
                    "proof-value",
                    now.AddMinutes(20),
                    now,
                    default
                )
            );
            receipts[i] = held.Id;
        }

        Assert.Equal(5, await store.PurgeAsync(now.AddMinutes(10), default));

        foreach (Guid id in receipts)
        {
            Assert.NotNull(await store.FindAsync(id, default));
        }
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            2,
            await context.Set<LoginContinuationRecord>().CountAsync()
        );
        Assert.Equal(0, await store.PurgeAsync(now.AddMinutes(10), default));
        Assert.Equal(2, await store.PurgeAsync(now.AddMinutes(30), default));
    }

    // The JSON the store protected for a continuation.
    private static async Task<string> PayloadAsync(PasswordFixture f, Guid id)
    {
        await using PasswordContext context = f.Factory.CreateDbContext();
        string stored = await context
            .Set<LoginContinuationRecord>()
            .Where(row => row.Id == id)
            .Select(row => row.ProtectedPayload)
            .SingleAsync();
        return f.StateProtector.Unprotect(
            "login-continuation:" + id.ToString("N"),
            stored
        );
    }

    private static LoginContinuation Continuation(
        AuthenticationSubject subject,
        DateTimeOffset now
    ) =>
        new(
            Guid.NewGuid(),
            AuthenticationRules.Hash(AuthenticationRules.Token()),
            subject,
            "test-product",
            AuthenticationRules.Hash(AuthenticationRules.Token()),
            LoginMethods.Password,
            now,
            new(1, 2, 3),
            StrongAuthenticationMethods.Totp,
            now,
            now.AddMinutes(5)
        );

    private static async Task<PasswordFixture> FixtureAsync(
        Action<IServiceCollection>? more = null
    )
    {
        var f = new PasswordFixture(more: more);
        await f.InitializeAsync();
        return f;
    }

    private static Task<PasswordLoginResult> VerifyAsync(
        PasswordFixture f,
        SessionClient client
    ) =>
        f.Passwords.VerifyLoginAsync(
            new("alice@example.com", PasswordFixture.Password, client)
            {
                NetworkPartition = PasswordFixture.Network,
            },
            false,
            default
        );

    private static LoginStart Start(
        SessionClient client,
        string? network = PasswordFixture.Network
    ) =>
        new(client, InteractiveSessionService.NewRequestId())
        {
            NetworkPartition = network,
        };

    private static LoginEpoch Epoch(AuthenticationAccount account) =>
        new(
            account.SecurityVersion,
            account.SessionVersion,
            account.CredentialVersion
        );

    private static async Task WriteAsync(PasswordFixture f, string write)
    {
        switch (write)
        {
            case "reset":
                await f.Passwords.SetPasswordAsync(
                    f.Subject,
                    "another correct passphrase",
                    "test:reset",
                    FactorChangeSessionEffect.RevokeAll
                );
                break;
            case "set":
                await f.Passwords.SetPasswordAsync(
                    f.Subject,
                    "another correct passphrase",
                    "test:set",
                    FactorChangeSessionEffect.Preserve
                );
                break;
            case "factor":
                AuthenticationAccount account = await f.AccountAsync();
                Assert.True(
                    await f.Store.TryCommitAsync(
                        new(
                            account with
                            {
                                RecoveryHashes = [],
                                CredentialVersion =
                                    account.CredentialVersion + 1,
                            },
                            account.Version,
                            null,
                            f.Clock.GetUtcNow(),
                            1,
                            "Test.FactorRemoved"
                        ),
                        default
                    )
                );
                break;
            default:
                await f.Store.InvalidateSubjectAsync(
                    f.Subject,
                    Guid.NewGuid(),
                    f.Clock.GetUtcNow(),
                    default
                );
                break;
        }
    }

    private static async Task<string> SeedFactorsAsync(PasswordFixture f)
    {
        await f.SeedAsync();
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        AuthenticationAccount account = await f.AccountAsync();
        string secret = Tasselli.Authentication.Totp.CreateSecret();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            f.Clock.GetUtcNow()
                        ),
                        RecoveryHashes =
                        [
                            AuthenticationRules.Hash(RecoveryCode),
                        ],
                    },
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );
        return secret;
    }

    private static long Step(PasswordFixture f) =>
        f.Clock.GetUtcNow().ToUnixTimeSeconds() / 30;

    private static string Code(PasswordFixture f, string secret) =>
        Tasselli.Authentication.Totp.Compute(secret, Step(f));

    private static string Wrong(PasswordFixture f, string secret) =>
        Tasselli.Authentication.Totp.Compute(secret, Step(f) - 20);

    private static async Task AssertErrorAsync(
        string code,
        Func<Task> action
    ) =>
        Assert.Equal(
            code,
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(action)
            ).Code
        );

    private static async Task AssertInvalidProofAsync(Func<Task> action) =>
        Assert.Equal(
            "Authentication.InvalidProof",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(action)
            ).Code
        );

    // LoginFlowService over the fixture, with a recording hook and a 6-argument
    // session service sharing its LoginFlowScope.
    private sealed class Harness
    {
        public PostLoginHookTests.RecordingHook Hook { get; } = new();

        public EfLoginContinuationStore<PasswordContext> Store { get; }

        private readonly Func<
            LoginAccess?,
            RememberedFactorAccess?,
            LoginFlowService
        > _flows;

        public LoginFlowService Flow { get; }

        public Harness(
            PasswordFixture f,
            ILoginContinuationStore? store = null,
            IStrongAuthenticationStore? accounts = null,
            Action<TasselliIdentityOptions>? configure = null,
            bool missing = false,
            IStrongAuthenticationAuthority? authority = null,
            Func<
                TasselliIdentityOptions,
                AuthenticationPolicyEvaluator
            >? evaluator = null,
            IAuthenticationAttemptLimiter? limiter = null,
            string applicationId = "test-product"
        )
        {
            var identity = new TasselliIdentityOptions();
            configure?.Invoke(identity);
            var flow = new LoginFlowScope();
            IOptions<InteractiveSessionOptions> session = Options.Create(
                new InteractiveSessionOptions
                {
                    Authority = "cloud",
                    ApplicationId = applicationId,
                }
            );
            Store = new(f.Factory, f.StateProtector);
            var sessions = new InteractiveSessionService(
                f.Store,
                new SessionPrincipalSource(f.Subject),
                session,
                f.Clock,
                [Hook],
                flow
            );
            AuthenticationPolicyEvaluator? policies = evaluator?.Invoke(
                identity
            );
            _flows = (access, remembered) =>
                new(
                    missing ? null : store ?? Store,
                    limiter
                        ?? f.Services.GetRequiredService<IAuthenticationAttemptLimiter>(),
                    accounts ?? f.Store,
                    authority ?? f.Authority,
                    sessions,
                    flow,
                    f.Services.GetRequiredService<AuthenticationActorScope>(),
                    Options.Create(identity),
                    f.Services.GetRequiredService<
                        IOptions<StrongAuthenticationOptions>
                    >(),
                    session,
                    new(TimeSpan.FromMinutes(15), 300),
                    f.Clock,
                    null,
                    policies
                )
                {
                    Access = access,
                    Remembered = remembered,
                };
            Flow = _flows(null, null);
        }

        // The flow of one request with its own Login point, as each request
        // has its own scope.
        public LoginFlowService With(
            LoginAccess access,
            RememberedFactorAccess? remembered = null
        ) => _flows(access, remembered);

        public async Task<LoginContinuation> FindAsync(string token)
        {
            Assert.True(
                OneTimeIntentService.TryParse(token, out Guid id, out _)
            );
            return (await Store.FindAsync(id, default))!;
        }
    }

    // Runs AfterReserve once, right after the first successful reserve.
    private sealed class ReserveSpy(ILoginContinuationStore inner)
        : ILoginContinuationStore
    {
        public Func<Task>? AfterReserve { get; set; }

        /// <summary>Makes the next reserve lose, as to a concurrent caller.</summary>
        public bool LoseNext { get; set; }

        /// <summary>Makes the next consume lose, as to a concurrent caller.</summary>
        public bool LoseConsume { get; set; }

        public int Finds { get; private set; }

        public Task CreateAsync(
            LoginContinuation continuation,
            CancellationToken cancellationToken
        ) => inner.CreateAsync(continuation, cancellationToken);

        public Task<LoginContinuation?> FindAsync(
            Guid id,
            CancellationToken cancellationToken
        )
        {
            Finds++;
            return inner.FindAsync(id, cancellationToken);
        }

        public async Task<LoginContinuation?> TryReserveAttemptAsync(
            Guid id,
            long version,
            string challengeId,
            string? requestHash,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        )
        {
            if (LoseNext)
            {
                LoseNext = false;
                return null;
            }
            LoginContinuation? reserved = await inner.TryReserveAttemptAsync(
                id,
                version,
                challengeId,
                requestHash,
                now,
                maximumAttempts,
                cancellationToken
            );
            if (reserved is not null && AfterReserve is { } hook)
            {
                AfterReserve = null;
                await hook();
            }
            return reserved;
        }

        public Task<bool> TryReleaseRequestAsync(
            Guid id,
            long version,
            CancellationToken cancellationToken
        ) => inner.TryReleaseRequestAsync(id, version, cancellationToken);

        public Task<bool> TryConsumeAsync(
            Guid id,
            string challengeId,
            string receiptRequestHash,
            string receiptProof,
            DateTimeOffset receiptUntil,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) =>
            LoseConsume
                ? Task.FromResult(false)
                : inner.TryConsumeAsync(
                    id,
                    challengeId,
                    receiptRequestHash,
                    receiptProof,
                    receiptUntil,
                    now,
                    cancellationToken
                );

        public Task DiscardAsync(
            Guid id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.DiscardAsync(id, now, cancellationToken);

        public Task<int> PurgeAsync(
            DateTimeOffset expiredBefore,
            CancellationToken cancellationToken
        ) => inner.PurgeAsync(expiredBefore, cancellationToken);
    }

    // Runs a write right before the given account read, counted from Arm.
    private sealed class ReadSpy(IStrongAuthenticationStore inner)
        : IStrongAuthenticationStore
    {
        private int _remaining;
        private Func<Task>? _write;

        public bool Ran { get; private set; }

        public void Arm(int read, Func<Task> write)
        {
            _remaining = read;
            _write = write;
        }

        public async Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        )
        {
            if (_write is { } write && --_remaining == 0)
            {
                _write = null;
                await write();
                Ran = true;
            }
            return await inner.ReadAsync(subject, cancellationToken);
        }

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) =>
            inner.FindByPasskeyAsync(
                authority,
                credentialId,
                cancellationToken
            );

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => inner.CreateChallengeAsync(challenge, cancellationToken);

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => inner.ReadChallengeAsync(challengeId, cancellationToken);

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.TryReserveAttemptAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => inner.TryCommitAsync(commit, cancellationToken);

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) =>
            inner.RegisterFailureAsync(
                challenge,
                now,
                maximumAttempts,
                cancellationToken
            );
    }

    // Acquires through the real limiter; every release fails.
    private sealed class FailingRelease(IAuthenticationAttemptLimiter inner)
        : IAuthenticationAttemptLimiter
    {
        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => inner.TryAcquireAsync(keys, now, cancellationToken);

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) =>
            Task.FromException(
                new InvalidOperationException("The release failed.")
            );
    }

    // Counts the SELECT statements the store runs.
    private sealed class SelectCounter : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            if (
                command
                    .CommandText.TrimStart()
                    .StartsWith("SELECT", StringComparison.OrdinalIgnoreCase)
            )
            {
                Interlocked.Increment(ref _count);
            }
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    private sealed class NoRecoveryPolicy : IIdentityPolicyProvider
    {
        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new PasswordPolicy(12, 128));

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                new MfaPolicy { AllowRecoverySessions = false }
            );
    }

    // A host authority that delegates to the Tasselli policy.
    private sealed class TasselliAuthority(
        Func<AuthenticationPolicyEvaluator> evaluator
    ) : IStrongAuthenticationAuthority
    {
        public Task<AuthenticationActor> GetActorAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationPolicy> AuthorizeAsync(
            AuthenticationActor actor,
            AuthenticationSubject? subject,
            AuthenticationOperation operation,
            CancellationToken cancellationToken
        ) =>
            new TasselliAuthenticationPolicy(evaluator()).AuthorizeAsync(
                actor,
                subject,
                operation,
                cancellationToken
            );
    }

    private sealed class BlockingResolver : IAuthenticationAccountResolver
    {
        private readonly System.Collections.Concurrent.ConcurrentDictionary<
            string,
            AccountResolution
        > _logins = new(StringComparer.OrdinalIgnoreCase);

        public void Set(string login, AccountResolution resolution) =>
            _logins[login] = resolution;

        public Task<AuthenticationSubject?> FindByLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _logins.TryGetValue(login, out AccountResolution? found)
                && found.Status == AccountResolutionStatus.Active
                    ? found.Subject
                    : null
            );

        public Task<AccountResolution?> ResolveLoginAsync(
            string login,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult(
                _logins.TryGetValue(login, out AccountResolution? found)
                    ? found
                    : null
            );

        public Task<AccountResolution?> ResolveSubjectAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<AccountResolution?>(
                _logins.Values.FirstOrDefault(found => found.Subject == subject)
                    ?? new AccountResolution(
                        subject,
                        AccountResolutionStatus.Active
                    )
            );
    }
}
