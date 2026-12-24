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
            await VerifyReadAsync(
                f,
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
        (result, read) = await VerifyReadAsync(
            f,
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

    // An enrollment raises the credential version. A host that adds the
    // factor through the store without raising it is refused all the same.
    [Theory]
    [InlineData(1)]
    [InlineData(0)]
    public async Task AFactorAddedAfterThePasswordCheckEndsTheLoginWithoutASession(
        int bump
    )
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
            await VerifyReadAsync(
                f,
                new("alice@example.com", PasswordFixture.Password, client)
                {
                    NetworkPartition = PasswordFixture.Network,
                },
                default
            );
        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);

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
                        CredentialVersion = account.CredentialVersion + bump,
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

        await AssertInvalidProofAsync(() =>
            h.Flow.StartAsync(result, read, Start(client), default)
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
            await VerifyReadAsync(
                f,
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
    public Task APasswordThatSignsInAloneStoresNoContinuation() =>
        SignsInAloneAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPasswordThatSignsInAloneStoresNoContinuation() =>
        SignsInAloneAsync(postgres: true);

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

    [Fact]
    public Task APasswordLoginTakesItsCountedCommands() =>
        CommandCountsAsync(postgres: false);

    // The server never sends more than SQLite, which batches no statements;
    // the same suite on SQL Server checks only that a wrong password and an
    // unknown login match.
    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAPasswordLoginTakesItsCountedCommands() =>
        CommandCountsAsync(postgres: true);

    // With the limiter of the EF store, whose release runs beside the flow on
    // a server and before it on SQLite.
    private static async Task SignsInAloneAsync(bool postgres)
    {
        await using var f = new PasswordFixture(postgres);
        await f.InitializeAsync();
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
        LoginStep step;
        await using (var read = new LoginRead())
        {
            PasswordLoginResult result = await f.Passwords.VerifyLoginAsync(
                new("alice@example.com", PasswordFixture.Password, client)
                {
                    NetworkPartition = PasswordFixture.Network,
                },
                read,
                default
            );
            Assert.Equal(postgres, read.Release != Task.CompletedTask);
            step = await h.Flow.StartAsync(
                result,
                read.Account,
                Start(client),
                default
            );
        }

        // The token never leaves the endpoint, so nothing is stored for it.
        Assert.Equal(LoginStepStatus.SignedIn, step.Status);
        Assert.Null(step.Continuation);
        await using PasswordContext context = f.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context.Set<InteractiveSessionRecord>().CountAsync()
        );
        Assert.Equal(
            0,
            await context.Set<LoginContinuationRecord>().CountAsync()
        );
        List<string> names = await context
            .Set<ActionLimitRecord>()
            .Where(row => row.Name == "password.login.name")
            .Select(row => row.Events)
            .ToListAsync();
        Assert.NotEmpty(names);
        Assert.All(names, Assert.Empty);

        // A host that calls the public method gets a token it can resend.
        LoginStep hosted = await h.Flow.StartAsync(
            await VerifyAsync(f, client),
            Start(client)
        );
        Assert.NotNull(hosted.Continuation);
        Assert.Equal(
            1,
            await context.Set<LoginContinuationRecord>().CountAsync()
        );
    }

    private static async Task<(
        PasswordLoginResult,
        AuthenticationAccount?
    )> VerifyReadAsync(
        PasswordFixture f,
        PasswordLoginRequest request,
        CancellationToken ct
    )
    {
        await using var read = new LoginRead();
        PasswordLoginResult result = await f.Passwords.VerifyLoginAsync(
            request,
            read,
            ct
        );
        return (result, read.Account);
    }

    private static async Task CommandCountsAsync(bool postgres)
    {
        var commands = new LoginCommands();
        var transactions = new LoginTransactions();
        await using var f = new PasswordFixture(
            postgres,
            interceptors: [commands, transactions]
        );
        await f.InitializeAsync();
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

        async Task<(int Commands, int Transactions)> CountAsync(
            string login,
            string password,
            string network
        )
        {
            SessionClient client = PasswordFixture.NewClient();
            commands.Clear();
            transactions.Clear();
            (PasswordLoginResult result, AuthenticationAccount? read) =
                await VerifyReadAsync(
                    f,
                    new(login, password, client) { NetworkPartition = network },
                    default
                );
            if (result.Status == PasswordLoginStatus.Succeeded)
            {
                Assert.Equal(
                    LoginStepStatus.SignedIn,
                    (
                        await h.Flow.StartAsync(
                            result,
                            read,
                            Start(client, network),
                            default
                        )
                    ).Status
                );
            }
            else
            {
                Assert.Equal(PasswordLoginStatus.Failed, result.Status);
            }
            return (commands.Count, transactions.Count);
        }

        // Every limit row new, then every row there: a wrong password and an
        // unknown login take the same commands either way. The first correct
        // password finds its name rows and makes its pair and network rows.
        (int, int) wrongCold = await CountAsync(
            "alice@example.com",
            "wrong password",
            "198.51.100.1"
        );
        (int, int) unknownCold = await CountAsync(
            "nobody@example.com",
            "wrong password",
            "198.51.100.2"
        );
        (int, int) wrong = await CountAsync(
            "alice@example.com",
            "wrong password",
            "198.51.100.1"
        );
        (int, int) unknown = await CountAsync(
            "nobody@example.com",
            "wrong password",
            "198.51.100.2"
        );
        (int, int) successNewNetwork = await CountAsync(
            "alice@example.com",
            PasswordFixture.Password,
            "198.51.100.3"
        );
        (int, int) success = await CountAsync(
            "alice@example.com",
            PasswordFixture.Password,
            "198.51.100.3"
        );

        Assert.Equal(wrongCold, unknownCold);
        Assert.Equal(wrong, unknown);
        // Commands and transaction commands (BEGIN, COMMIT, ROLLBACK and
        // savepoints) on SQLite: in 0.37.0 these counts were 23 and 14, 15
        // and 2, 45 and 18, 41 and 12.
        (int, int)[] sqlite = [(21, 10), (17, 4), (39, 12), (37, 10)];
        (int, int)[] counted = [wrongCold, wrong, successNewNetwork, success];
        if (!postgres)
        {
            Assert.Equal(sqlite, counted);
        }
        else if (!TestServer.UsesSqlServer)
        {
            Assert.All(sqlite.Zip(counted), pair =>
                Assert.True(
                    pair.Second.Item1 <= pair.First.Item1
                        && pair.Second.Item2 <= pair.First.Item2,
                    pair.ToString()
                )
            );
        }
    }

    private sealed class LoginCommands : DbCommandInterceptor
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
            Interlocked.Increment(ref _count);
            return base.ReaderExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<
            InterceptionResult<int>
        > NonQueryExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<int> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<
            InterceptionResult<object>
        > ScalarExecutingAsync(
            DbCommand command,
            CommandEventData eventData,
            InterceptionResult<object> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.ScalarExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }
    }

    // BEGIN, COMMIT, ROLLBACK and every savepoint command.
    private sealed class LoginTransactions : DbTransactionInterceptor
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        public void Clear() => Volatile.Write(ref _count, 0);

        public override ValueTask<
            InterceptionResult<DbTransaction>
        > TransactionStartingAsync(
            DbConnection connection,
            TransactionStartingEventData eventData,
            InterceptionResult<DbTransaction> result,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _count);
            return base.TransactionStartingAsync(
                connection,
                eventData,
                result,
                cancellationToken
            );
        }

        public override ValueTask<InterceptionResult> TransactionCommittingAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => Counted(result);

        public override ValueTask<InterceptionResult> TransactionRollingBackAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => Counted(result);

        public override ValueTask<InterceptionResult> CreatingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => Counted(result);

        public override ValueTask<InterceptionResult> ReleasingSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => Counted(result);

        public override ValueTask<InterceptionResult> RollingBackToSavepointAsync(
            DbTransaction transaction,
            TransactionEventData eventData,
            InterceptionResult result,
            CancellationToken cancellationToken = default
        ) => Counted(result);

        private ValueTask<InterceptionResult> Counted(InterceptionResult result)
        {
            Interlocked.Increment(ref _count);
            return ValueTask.FromResult(result);
        }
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
