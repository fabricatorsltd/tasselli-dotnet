using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The provider grants of a restored database: the check of their keys, what
// production keeps and what a copy deletes. The rows come from the store, so
// the steps read what it writes.
public sealed class ProviderGrantRecoveryTests
{
    private const int Many = RecoveryWork.PageSize + 100;

    private static readonly AuthenticationSubject Subject = new(
        "cloud",
        TestUserIds.Of("alice")
    );

    [Fact]
    public Task Sqlite_production_keeps_and_counts_the_grants() =>
        ProductionAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_production_keeps_and_counts_the_grants() =>
        ProductionAsync(postgres: true);

    [Fact]
    public Task Sqlite_a_copy_deletes_the_grants_and_then_their_key() =>
        CopyAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_copy_deletes_the_grants_and_then_their_key() =>
        CopyAsync(postgres: true);

    [Fact]
    public Task Sqlite_the_newest_grants_say_whether_the_keys_are_there() =>
        KeysAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_the_newest_grants_say_whether_the_keys_are_there() =>
        KeysAsync(postgres: true);

    // Without its key row the store uses no grant, whatever their payloads.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Grants_without_a_readable_key_row_are_unreadable(
        bool missing
    )
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        await AcceptAsync(f, "apple", "one");
        if (missing)
        {
            await using RecoveryStoresContext context = await f.OpenAsync();
            await context
                .Set<ProviderGrantRecord>()
                .Where(row => row.State == GrantHarness.KeyRow)
                .ExecuteDeleteAsync();
        }
        else
        {
            f.Secrets.BrokenPurpose = "provider-grant-key";
        }

        RecoveryStepResult result = await f.RunAsync(
            "provider-grants.keys",
            new FakeRecoveryContext()
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.Counts["unreadable"]);
    }

    [Fact]
    public async Task A_store_with_its_key_row_alone_checks_that_one()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        await AcceptAsync(f, "apple", "one");
        await using (RecoveryStoresContext context = await f.OpenAsync())
        {
            await context
                .Set<ProviderGrantRecord>()
                .Where(row => row.State != GrantHarness.KeyRow)
                .ExecuteDeleteAsync();
        }

        RecoveryStepResult result = await RunAsync();
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(1, result.Counts["readable"]);

        f.Secrets.Broken = true;
        Assert.Equal(RecoveryOutcome.Failed, (await RunAsync()).Outcome);

        Task<RecoveryStepResult> RunAsync() =>
            f.RunAsync("provider-grants.keys", new FakeRecoveryContext());
    }

    // The contract of ISecretProtector: a failure whose cause is not
    // cryptographic is temporary, so it is not a lost key that an operator may
    // accept.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_key_store_that_does_not_answer_is_not_a_lost_key(
        bool wrapped
    )
    {
        await using var f = new AuthenticationRecoveryFixture(more: services =>
            services.AddSingleton<ISecretProtector>(new AwayProtector(wrapped))
        );
        await f.InitializeAsync();
        await AcceptAsync(f, "apple", "one");

        Exception error = await Assert.ThrowsAnyAsync<Exception>(() =>
            f.RunAsync("provider-grants.keys", new FakeRecoveryContext())
        );

        Assert.IsType<TimeoutException>(error.GetBaseException());
    }

    private static async Task ProductionAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        await AcceptAsync(f, "apple", "unbound");
        await AcceptAsync(f, "apple", "bound", Subject);
        await AcceptAsync(f, "google", "waiting", Subject);
        await Store(f).QueueRevocationAsync(Subject, "google", default);
        string before = await RowsAsync(f);
        f.Secrets.Broken = true;
        foreach (bool apply in new[] { false, true })
        {
            RecoveryStepResult result = await f.RunAsync(
                "provider-grants",
                new FakeRecoveryContext { Apply = apply }
            );

            Assert.Equal(
                apply ? RecoveryOutcome.Done : RecoveryOutcome.WouldChange,
                result.Outcome
            );
            Assert.Equal(1, result.Counts["unbound"]);
            Assert.Equal(1, result.Counts["waiting for revocation"]);
        }
        Assert.Equal(before, await RowsAsync(f));
        Assert.Equal(0, await RevocationsAsync(f));
    }

    private static async Task CopyAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        await AcceptAsync(f, "apple", "one", Subject);
        await f.AddAsync(
            Enumerable
                .Range(1, Many - 1)
                .Select(index => new ProviderGrantRecord
                {
                    Id = Guid.NewGuid(),
                    Authority = "cloud",
                    AccountHash = AuthenticationRules.Hash("account" + index),
                    ProviderId = "apple",
                    OAuthClientId = GrantHarness.Web,
                    State = index % 2,
                    ProtectedPayload = "none",
                })
        );
        // A test host has none of the keys.
        f.Secrets.Broken = true;
        var dry = new FakeRecoveryContext
        {
            Purpose = RecoveryPurpose.Copy,
            Apply = false,
        };

        RecoveryStepResult counted = await f.RunAsync("provider-grants", dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(Many, counted.Counts["deleted"]);
        Assert.Equal(0, dry.Continued);

        // Stopped after the first page, and again before the key row.
        await StopAsync(2);
        Assert.Equal(
            Many - RecoveryWork.PageSize + 1,
            await f.CountAsync<ProviderGrantRecord>()
        );
        await StopAsync(3);
        Assert.Equal(
            1,
            await f.CountAsync<ProviderGrantRecord>(row =>
                row.State == GrantHarness.KeyRow
            )
        );
        Assert.Equal(1, await f.CountAsync<ProviderGrantRecord>());

        RecoveryStepResult result = await f.RunAsync(
            "provider-grants",
            new FakeRecoveryContext { Purpose = RecoveryPurpose.Copy }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(0, result.Counts["deleted"]);
        Assert.Equal(0, await f.CountAsync<ProviderGrantRecord>());
        Assert.Equal(0, await RevocationsAsync(f));

        Task StopAsync(int page) =>
            Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
                f.RunAsync(
                    "provider-grants",
                    new FakeRecoveryContext
                    {
                        Purpose = RecoveryPurpose.Copy,
                        LoseLeaseAt = page,
                    }
                )
            );
    }

    private static async Task KeysAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        await AcceptAsync(f, "old", "one");
        f.Clock.Advance(TimeSpan.FromHours(1));
        for (int index = 0; index < 98; index++)
        {
            await AcceptAsync(f, "new", "account-" + index);
        }
        // The ring has a newer key now: the store would wrap its own again.
        f.Secrets.Generation = 1;
        string before = await RowsAsync(f);

        RecoveryStepResult result = await RunAsync();
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(99, result.Counts["readable"]);
        Assert.Equal(0, result.Counts["unreadable"]);

        f.Secrets.BrokenPurpose = "new";
        result = await RunAsync();
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(1, result.Counts["readable"]);
        Assert.Equal(98, result.Counts["unreadable"]);

        // With a full sample of newer grants the old one is not in it.
        f.Secrets.Generation = 0;
        await AcceptAsync(f, "new", "account-98");
        await AcceptAsync(f, "new", "account-99");
        f.Secrets.Generation = 1;
        foreach (bool apply in new[] { false, true })
        {
            result = await RunAsync(apply);
            Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
            Assert.Equal(100, result.Counts["unreadable"]);
        }
        result = await RunAsync(accept: true);
        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(100, result.Counts["unreadable"]);
        Assert.StartsWith(before[..before.IndexOf('\n')], await RowsAsync(f));

        Task<RecoveryStepResult> RunAsync(
            bool apply = true,
            bool accept = false
        ) =>
            f.RunAsync(
                "provider-grants.keys",
                new FakeRecoveryContext
                {
                    With = new(FakeRecoveryContext.RestorePoint, "ops:restore")
                    {
                        StoppedAt = FakeRecoveryContext.RestorePoint,
                        Apply = apply,
                        AcceptUnreadableKeys = accept,
                    },
                }
            );
    }

    private static Task AcceptAsync(
        AuthenticationRecoveryFixture f,
        string provider,
        string account,
        AuthenticationSubject? bound = null
    ) =>
        Store(f)
            .AcceptAsync(
                new(
                    new ProviderAccountKey(
                        provider,
                        GrantHarness.Issuer,
                        account
                    ),
                    GrantHarness.Web,
                    OidcLoginPurpose.Login,
                    "context-1",
                    ProviderTokenOrigin.Redirect,
                    f.Clock.GetUtcNow(),
                    bound,
                    "refresh-token",
                    null,
                    null,
                    []
                ),
                default
            );

    // A process of its own, which reads the key row again.
    private static EfProviderGrantStore<RecoveryStoresContext> Store(
        AuthenticationRecoveryFixture f
    ) =>
        new(
            f.Factory,
            f.Secrets,
            new(f.Factory, f.State),
            "cloud",
            Options.Create(new ProviderGrantStoreOptions()),
            f.Clock
        );

    // Every value the steps could change, the key row first.
    private static async Task<string> RowsAsync(AuthenticationRecoveryFixture f)
    {
        await using RecoveryStoresContext context = await f.OpenAsync();
        ProviderGrantRecord[] rows = await context
            .Set<ProviderGrantRecord>()
            .AsNoTracking()
            .OrderByDescending(row => row.State == GrantHarness.KeyRow)
            .ThenBy(row => row.Id)
            .ToArrayAsync();
        return string.Join(
            '\n',
            rows.Select(row =>
                $"{row.Id} {row.State} {row.Version} {row.SubjectKey} {row.ProtectedPayload}"
            )
        );
    }

    private static Task<int> RevocationsAsync(
        AuthenticationRecoveryFixture f
    ) =>
        f.StoreAsync<IProviderTokenRevocation, int>(service =>
            Task.FromResult(((GrantRevocation)service).Requests.Count)
        );

    private sealed class AwayProtector(bool wrapped) : ISecretProtector
    {
        public string Protect(SecretProtectionScope scope, string plaintext) =>
            throw new NotSupportedException();

        public string Unprotect(SecretProtectionScope scope, string ciphertext)
        {
            var away = new TimeoutException("The key store is away.");
            throw wrapped
                ? new CryptographicException("Not decrypted.", away)
                : away;
        }
    }
}
