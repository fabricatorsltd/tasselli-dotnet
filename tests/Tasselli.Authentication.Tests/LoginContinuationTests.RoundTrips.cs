using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The account read of the password check reused by the login flow: the
// method offer, the continuation and the primary proof take no read of
// their own, and anything that moved since stops the login.
public sealed partial class LoginContinuationTests
{
    [Fact]
    public async Task APasswordLoginReadsTheAccountOnlyInThePasswordCheck()
    {
        await using PasswordFixture f = await FixtureAsync();
        string secret = await SeedFactorsAsync(f);
        f.Authority.LoginAssurance = AuthenticationAssurance.Primary;
        var reads = new AccountReads();
        var factory = new PasswordContextFactory(
            new DbContextOptionsBuilder<PasswordContext>()
                .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                .AddInterceptors(reads)
                .Options
        );
        var accounts = new EfStrongAuthenticationStore<PasswordContext>(
            factory,
            f.StateProtector
        );
        Harness h = new(
            f,
            new EfLoginContinuationStore<PasswordContext>(
                factory,
                f.StateProtector
            )
            {
                Accounts = accounts,
            },
            accounts
        );
        SessionClient client = PasswordFixture.NewClient();

        (PasswordLoginResult result, AuthenticationAccount? read) =
            await f.Passwords.VerifyLoginReadAsync(
                new("alice@example.com", PasswordFixture.Password, client)
                {
                    NetworkPartition = PasswordFixture.Network,
                },
                default
            );
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.Equal(f.Subject, read!.Subject);
        reads.Clear();
        LoginStep signedIn = await h.Flow.StartAsync(
            result,
            read,
            Start(client),
            default
        );
        Assert.Equal(LoginStepStatus.SignedIn, signedIn.Status);
        Assert.Equal(0, reads.Count);

        // A subject asked for a factor takes the same reads up to it.
        f.Authority.LoginAssurance = AuthenticationAssurance.Recovery;
        (result, read) = await f.Passwords.VerifyLoginReadAsync(
            new("alice@example.com", PasswordFixture.Password, client)
            {
                NetworkPartition = PasswordFixture.Network,
            },
            default
        );
        reads.Clear();
        LoginStep factor = await h.Flow.StartAsync(
            result,
            read,
            Start(client),
            default
        );
        Assert.Equal(LoginStepStatus.SecondFactorRequired, factor.Status);
        Assert.Equal(0, reads.Count);
        Assert.Equal(
            AuthenticationAssurance.MultiFactor,
            (
                await h.Flow.CompleteSecondFactorAsync(
                    factor.Continuation!,
                    StrongAuthenticationMethods.Totp,
                    Code(f, secret),
                    Start(client)
                )
            )
                .Grant!
                .Session
                .Authentication
                .Assurance
        );

        // Without the read, the method offer, the continuation and the
        // primary proof each read the account, as before.
        f.Authority.LoginAssurance = AuthenticationAssurance.Primary;
        result = await VerifyAsync(f, client);
        reads.Clear();
        await h.Flow.StartAsync(result, Start(client));
        Assert.Equal(3, reads.Count);
    }

    [Fact]
    public async Task AFactorEnrolledAfterThePasswordCheckEndsTheLoginWithoutASession()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(
            f,
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
            {
                Accounts = f.Store,
            }
        );
        SessionClient client = PasswordFixture.NewClient();
        (PasswordLoginResult result, AuthenticationAccount? read) =
            await f.Passwords.VerifyLoginReadAsync(
                new("alice@example.com", PasswordFixture.Password, client)
                {
                    NetworkPartition = PasswordFixture.Network,
                },
                default
            );
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);

        // The commit a TOTP enrollment makes: the factor and a new
        // credential version, between the hash and the completion.
        AuthenticationAccount account = await f.AccountAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            Tasselli.Authentication.Totp.CreateSecret(),
                            0,
                            f.Clock.GetUtcNow()
                        ),
                        CredentialVersion = account.CredentialVersion + 1,
                        Completions = [],
                    },
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.TotpEnrolled"
                ),
                default
            )
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                h.Flow.StartAsync(result, read, Start(client), default)
            );
        Assert.Contains(
            error.Code,
            (string[])["Authentication.Conflict", "Authentication.InvalidProof"]
        );
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            0,
            await context.Set<InteractiveSessionRecord>().CountAsync()
        );
        Assert.Empty(h.Hook.Calls);
        Assert.NotNull((await f.AccountAsync()).Totp);
    }

    [Fact]
    public async Task AnAccountWriteThatMovesOnlyItsVersionKeepsTheLogin()
    {
        await using PasswordFixture f = await FixtureAsync();
        await f.SeedAsync();
        Harness h = new(
            f,
            new EfLoginContinuationStore<PasswordContext>(
                f.Factory,
                f.StateProtector
            )
            {
                Accounts = f.Store,
            }
        );
        SessionClient client = PasswordFixture.NewClient();
        (PasswordLoginResult result, AuthenticationAccount? read) =
            await f.Passwords.VerifyLoginReadAsync(
                new("alice@example.com", PasswordFixture.Password, client)
                {
                    NetworkPartition = PasswordFixture.Network,
                },
                default
            );
        AuthenticationAccount account = await f.AccountAsync();
        Assert.Equal(account.Version, read!.Version);
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    account,
                    account.Version,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.Verified"
                ),
                default
            )
        );

        LoginStep step = await h.Flow.StartAsync(
            result,
            read,
            Start(client),
            default
        );

        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Empty((await f.AccountAsync()).Completions);
    }

    [Fact]
    public async Task AReserveBuildsTheContinuationTheStoreWouldReadBack()
    {
        await using PasswordFixture f = await FixtureAsync();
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
        ILoginContinuationShortcuts shortcut = store;
        DateTimeOffset now = f.Clock.GetUtcNow();
        LoginContinuation created = Continuation(f.Subject, now);
        await store.CreateAsync(created, default);
        string requestHash = new('a', 64);
        // A first reserve, then a release of its request digest, which
        // moves no version.
        Assert.True(
            await shortcut.TryReserveAsync(
                created.Id,
                0,
                "challenge-1",
                requestHash,
                now,
                5,
                default
            )
        );
        Assert.True(await store.TryReleaseRequestAsync(created.Id, 1, default));
        LoginContinuation current = (
            await store.FindAsync(created.Id, default)
        )!;
        DateTimeOffset later = now.AddSeconds(30)
            .ToOffset(TimeSpan.FromHours(2));

        int before = selects.Count;
        Assert.True(
            await shortcut.TryReserveAsync(
                current.Id,
                current.Version,
                "challenge-2",
                requestHash,
                later,
                5,
                default
            )
        );
        Assert.Equal(before, selects.Count);
        Assert.Equal(
            await store.FindAsync(created.Id, default),
            LoginFlowService.Reserved(
                current,
                "challenge-2",
                requestHash,
                later
            )
        );
        // A stale version reserves nothing.
        Assert.False(
            await shortcut.TryReserveAsync(
                current.Id,
                current.Version,
                "challenge-3",
                null,
                later,
                5,
                default
            )
        );
    }

    private sealed class AccountReads : DbCommandInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Clear() => Volatile.Write(ref _count, 0);

        public override ValueTask<
            InterceptionResult<DbDataReader>
        > ReaderExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<DbDataReader> result,
            CancellationToken cancellationToken = default
        )
        {
            string text = command.CommandText.TrimStart();
            if (
                text.StartsWith("SELECT", StringComparison.OrdinalIgnoreCase)
                && text.Contains(
                    "FROM \"authentication_accounts\"",
                    StringComparison.Ordinal
                )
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
}
