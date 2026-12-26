using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The check that the key ring still reads the accounts.
public sealed class AuthenticationRecoveryKeysTests
{
    [Fact]
    public Task Sqlite_the_newest_accounts_say_whether_the_keys_are_there() =>
        AccountsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_the_newest_accounts_say_whether_the_keys_are_there() =>
        AccountsAsync(postgres: true);

    [Fact]
    public async Task A_store_without_accounts_passes()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        f.State.Lost = true;

        RecoveryStepResult result = await f.RunAsync(
            "accounts.keys",
            new FakeRecoveryContext()
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(0, result.Counts["readable"]);
        Assert.Equal(0, result.Counts["unreadable"]);
    }

    // An account whose events were purged, or whose context does not map
    // them, is still an account that has to be read.
    [Fact]
    public async Task Accounts_without_events_are_read_too()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        await f.AddAccountAsync("alice");
        await using (RecoveryStoresContext context = await f.OpenAsync())
        {
            await context.Set<AuthenticationAuditRecord>().ExecuteDeleteAsync();
        }
        f.State.Lost = true;

        Assert.Equal(
            RecoveryOutcome.Failed,
            (
                await f.RunAsync("accounts.keys", new FakeRecoveryContext())
            ).Outcome
        );
    }

    [Fact]
    public async Task A_context_without_the_events_still_checks_its_accounts()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            "Data Source=:memory:"
        );
        await connection.OpenAsync();
        await using ServiceProvider services = new ServiceCollection()
            .AddSingleton<
                IAuthenticationStateProtector,
                LosableStateProtector
            >()
            .AddDbContextFactory<RecoveryAccountsContext>(options =>
                options.UseSqlite(connection)
            )
            .AddStrongAuthenticationStore<RecoveryAccountsContext>()
            .BuildServiceProvider();
        await using (
            RecoveryAccountsContext context = await services
                .GetRequiredService<
                    IDbContextFactory<RecoveryAccountsContext>
                >()
                .CreateDbContextAsync()
        )
        {
            await context.Database.EnsureCreatedAsync();
            context.Add(
                new AuthenticationAccountRecord
                {
                    Key = new string('a', 64),
                    ProtectedPayload = "none",
                }
            );
            await context.SaveChangesAsync();
        }
        await using AsyncServiceScope scope = services.CreateAsyncScope();

        RecoveryStepResult result = await scope
            .ServiceProvider.GetServices<IRecoveryStep>()
            .Single(step => step.Name == "tasselli.accounts.keys")
            .RunAsync(new FakeRecoveryContext(), default);

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.Counts["unreadable"]);
    }

    // The usual cause: the key directory was not restored, and the command
    // must not make a new key.
    [Fact]
    public async Task An_empty_key_ring_that_may_not_grow_fails_the_check()
    {
        DirectoryInfo keys = Directory.CreateTempSubdirectory("tasselli-keys-");
        try
        {
            await using ServiceProvider ring = new ServiceCollection()
                .AddDataProtection()
                .DisableAutomaticKeyGeneration()
                .PersistKeysToFileSystem(keys)
                .Services.BuildServiceProvider();
            await using var f = new AuthenticationRecoveryFixture();
            await f.InitializeAsync();
            await f.AddAccountAsync("alice");
            f.State.Ring = new DataProtectionAuthenticationStateProtector(
                ring.GetRequiredService<IDataProtectionProvider>()
            );

            RecoveryStepResult result = await f.RunAsync(
                "accounts.keys",
                new FakeRecoveryContext { Apply = false }
            );

            Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
            Assert.Equal(1, result.Counts["unreadable"]);
            Assert.Empty(keys.GetFiles());
        }
        finally
        {
            keys.Delete(recursive: true);
        }
    }

    private static async Task AccountsAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        // Older accounts first, then a full sample of newer ones.
        AuthenticationSubject old = await f.AddAccountAsync("old");
        f.Clock.Advance(TimeSpan.FromHours(1));
        List<AuthenticationSubject> newer = [];
        for (int index = 0; index < 100; index++)
        {
            newer.Add(await f.AddAccountAsync("new-" + index));
        }

        RecoveryStepResult result = await RunAsync(new());
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(100, result.Counts["readable"]);
        Assert.Equal(0, result.Counts["unreadable"]);

        // Some are gone: the report counts them and the run goes on.
        Lose(newer[..3]);
        result = await RunAsync(new());
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(97, result.Counts["readable"]);
        Assert.Equal(3, result.Counts["unreadable"]);

        // A ring from before the newer accounts still reads the old one, which
        // is not in the sample.
        Lose(newer);
        foreach (bool apply in new[] { false, true })
        {
            result = await RunAsync(new() { Apply = apply });
            Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
            Assert.Equal(100, result.Counts["unreadable"]);
        }
        result = await RunAsync(
            new()
            {
                With = new(FakeRecoveryContext.RestorePoint, "ops:restore")
                {
                    StoppedAt = FakeRecoveryContext.RestorePoint,
                    Apply = true,
                    AcceptUnreadableKeys = true,
                },
            }
        );
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(100, result.Counts["unreadable"]);
        Assert.NotNull(await f.AccountAsync(old));

        Task<RecoveryStepResult> RunAsync(FakeRecoveryContext run) =>
            f.RunAsync("accounts.keys", run);

        void Lose(IEnumerable<AuthenticationSubject> subjects) =>
            f.State.LostPurposes.UnionWith(
                subjects.Select(subject =>
                    "account:" + AuthenticationRules.SubjectKey(subject)
                )
            );
    }
}
