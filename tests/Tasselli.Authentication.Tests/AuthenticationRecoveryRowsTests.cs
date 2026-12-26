using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.OneTimeIntents;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The steps that end every row of a table: sessions, links, challenges.
public sealed class AuthenticationRecoveryRowsTests
{
    private const int Many = RecoveryWork.PageSize + 100;
    private static readonly string Account = new('a', 64);

    public static TheoryData<string> Tables { get; } =
    [
        "challenges",
        "login-continuations",
        "oidc-login-intents",
        "external-login-intents",
        "one-time-intents",
        "action-confirmations",
        "remembered-factors",
    ];

    [Fact]
    public Task Sqlite_sessions_end_in_pages_and_the_account_stays() =>
        SessionsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_sessions_end_in_pages_and_the_account_stays() =>
        SessionsAsync(postgres: true);

    [Theory]
    [MemberData(nameof(Tables))]
    public Task Sqlite_one_time_state_is_deleted_in_pages(string step) =>
        DeletesAsync(step, postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task Postgres_one_time_state_is_deleted_in_pages()
    {
        foreach (string step in Tables)
        {
            await DeletesAsync(step, postgres: true);
        }
    }

    // No index answers these, and the default of 30 seconds would end every
    // attempt on a large database that was just restored.
    [Theory]
    [InlineData("sessions")]
    [InlineData("factors")]
    [InlineData("accounts.keys")]
    public async Task A_query_that_reads_a_whole_table_has_the_time_for_it(
        string step
    )
    {
        var sent = new SentCommands();
        await using var f = new AuthenticationRecoveryFixture(more: services =>
            services.ConfigureDbContext<RecoveryStoresContext>(options =>
                options.AddInterceptors(sent)
            )
        );
        await f.InitializeAsync();
        sent.Queries.Clear();

        if (step == "accounts.keys")
        {
            await f.RunAsync(step, new FakeRecoveryContext());
        }
        else
        {
            await f.NewestRowAsync(step);
        }

        Assert.NotEmpty(sent.Queries);
        Assert.All(sent.Queries, query => Assert.Equal(600, query.Timeout));
    }

    // Revoked rows stay in the table, and a page does not read them again.
    [Fact]
    public async Task Each_page_of_sessions_goes_on_after_the_one_before()
    {
        var sent = new SentCommands();
        await using var f = new AuthenticationRecoveryFixture(more: services =>
            services.ConfigureDbContext<RecoveryStoresContext>(options =>
                options.AddInterceptors(sent)
            )
        );
        await f.InitializeAsync();
        await f.AddAsync(AccountRow());
        await f.AddAsync(
            Enumerable.Range(0, Many).Select(_ => Session(f.Clock.GetUtcNow()))
        );
        sent.Queries.Clear();

        await f.RunAsync("sessions", new FakeRecoveryContext());

        // Two pages, the end of the table, and once more from its start.
        Assert.Equal(
            [false, true, true, false],
            sent.Queries.Select(query => query.Text.Contains("\"Id\" > @"))
        );
        // The last one passes every row that is done.
        Assert.All(sent.Queries, query => Assert.Equal(600, query.Timeout));
    }

    [Fact]
    public async Task The_newest_session_is_the_one_created_last()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        Assert.Null(await f.NewestRowAsync("sessions"));
        DateTimeOffset newest = f.Clock.GetUtcNow();
        await f.AddAsync([
            AccountRow(),
            Session(newest.AddHours(-1)),
            Session(newest),
            Session(newest.AddHours(-2)),
        ]);

        Assert.Equal(newest, await f.NewestRowAsync("sessions"));
        Assert.Null(await f.NewestRowAsync("challenges"));
    }

    // The store keeps a row for each subject and purpose to queue their
    // replacements, which is no link.
    [Fact]
    public async Task The_links_that_look_unused_are_counted_apart()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        await f.StoreAsync<IOneTimeIntentStore, bool>(async store =>
        {
            await store.ReplaceForSubjectAsync(
                new(
                    Guid.NewGuid(),
                    "product.invitation",
                    new("cloud", TestUserIds.Of("invited")),
                    0,
                    AuthenticationRules.Hash("invitation"),
                    now,
                    now.AddDays(30)
                ),
                "product.invitation",
                default
            );
            return true;
        });
        await f.AddAsync([
            Intent(now, now.AddMinutes(-1), null),
            Intent(now, now.AddMinutes(1), now),
        ]);
        foreach (bool apply in new[] { false, true })
        {
            RecoveryStepResult result = await f.RunAsync(
                "one-time-intents",
                new FakeRecoveryContext { Apply = apply }
            );

            Assert.Equal(4, result.Counts["deleted"]);
            Assert.Equal(1, result.Counts["unused"]);
        }
        Assert.Equal(0, await f.CountAsync<OneTimeIntentRecord>());
    }

    private static async Task SessionsAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        InteractiveSessionRecord ended = Session(now);
        ended.RevokedUtcTicks = 7;
        await f.AddAsync([
            AccountRow(),
            ended,
            .. Enumerable.Range(0, Many).Select(_ => Session(now)),
        ]);
        var dry = new FakeRecoveryContext { Apply = false };

        RecoveryStepResult counted = await f.RunAsync("sessions", dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(Many, counted.Counts["revoked"]);
        Assert.Equal(0, dry.Continued);
        Assert.Equal(Many, await LiveAsync());

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            f.RunAsync("sessions", new FakeRecoveryContext { LoseLeaseAt = 2 })
        );
        Assert.Equal(Many - RecoveryWork.PageSize, await LiveAsync());

        // A copy ends them too.
        RecoveryStepResult result = await f.RunAsync(
            "sessions",
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(Many - RecoveryWork.PageSize, result.Counts["revoked"]);
        Assert.Equal(0, await LiveAsync());
        Assert.Equal(
            Many,
            await f.CountAsync<InteractiveSessionRecord>(row =>
                row.RevokedUtcTicks == now.UtcTicks
            )
        );
        Assert.Equal(
            0,
            (await f.RunAsync("sessions", new FakeRecoveryContext())).Counts[
                "revoked"
            ]
        );
        // The row that was already ended keeps its instant, the account its
        // version, and nothing was decrypted: its payload is no payload.
        Assert.Equal(
            1,
            await f.CountAsync<InteractiveSessionRecord>(row =>
                row.RevokedUtcTicks == 7
            )
        );
        Assert.Equal(
            1,
            await f.CountAsync<AuthenticationAccountRecord>(row =>
                row.SessionVersion == 3 && row.SecurityVersion == 2
            )
        );
        Assert.Equal(0, f.State.Reads);

        Task<int> LiveAsync() =>
            f.CountAsync<InteractiveSessionRecord>(row =>
                row.RevokedUtcTicks == null
            );
    }

    private static async Task DeletesAsync(string step, bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        await f.AddAsync(AccountRow());
        await f.AddAsync(
            Enumerable
                .Range(0, Many)
                .Select(index => Row(step, index, f.Clock.GetUtcNow()))
        );
        var dry = new FakeRecoveryContext { Apply = false };

        RecoveryStepResult counted = await f.RunAsync(step, dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(Many, counted.Counts["deleted"]);
        Assert.Equal(0, dry.Continued);

        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            f.RunAsync(step, new FakeRecoveryContext { LoseLeaseAt = 2 })
        );
        // A copy deletes them too, and what is left is one page less.
        RecoveryStepResult result = await f.RunAsync(
            step,
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(Many - RecoveryWork.PageSize, result.Counts["deleted"]);
        Assert.Equal(
            0,
            (await f.RunAsync(step, new FakeRecoveryContext())).Counts[
                "deleted"
            ]
        );
        Assert.Equal(1, await f.CountAsync<AuthenticationAccountRecord>());
        Assert.Equal(0, f.State.Reads);
    }

    private static object Row(string step, int index, DateTimeOffset now)
    {
        string id = AuthenticationRules.Hash(step + index);
        long expires = now.AddMinutes(5).UtcTicks;
        return step switch
        {
            "challenges" => new AuthenticationChallengeRecord
            {
                Key = id,
                ExpiresUtcTicks = expires,
                ProtectedPayload = "none",
            },
            "login-continuations" => new LoginContinuationRecord
            {
                Id = Guid.NewGuid(),
                AccountKey = Account,
                ExpiresUtcTicks = expires,
            },
            "oidc-login-intents" => new OidcLoginIntentRecord
            {
                Id = id,
                ExpiresUtcTicks = expires,
            },
            "external-login-intents" => new ExternalLoginIntentRecord
            {
                Id = id,
                ExpiresUtcTicks = expires,
            },
            "one-time-intents" => Intent(now, now.AddMinutes(5), null),
            "action-confirmations" => new ActionConfirmationRecord
            {
                Id = Guid.NewGuid(),
                ChallengeExpiresUtcTicks = expires,
            },
            _ => new RememberedFactorRecord
            {
                Id = Guid.NewGuid(),
                SecretHash = id,
                ExpiresUtcTicks = expires,
            },
        };
    }

    private static AuthenticationAccountRecord AccountRow() =>
        new()
        {
            Key = Account,
            SecurityVersion = 2,
            SessionVersion = 3,
            ProtectedPayload = "none",
        };

    private static InteractiveSessionRecord Session(DateTimeOffset created) =>
        new()
        {
            Id = Guid.NewGuid(),
            AccountKey = Account,
            CreatedUtcTicks = created.UtcTicks,
        };

    private static OneTimeIntentRecord Intent(
        DateTimeOffset created,
        DateTimeOffset expires,
        DateTimeOffset? consumed
    ) =>
        new()
        {
            Id = Guid.NewGuid(),
            CreatedUtcTicks = created.UtcTicks,
            ExpiresUtcTicks = expires.UtcTicks,
            ConsumedUtcTicks = consumed?.UtcTicks,
        };
}
