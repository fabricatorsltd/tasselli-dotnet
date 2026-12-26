using System.Security.Cryptography;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The steps that follow the history: a password and the factors somebody
// replaced after the restore point.
public sealed class AuthenticationRecoverySubjectsTests
{
    private const string Hash = AuthenticationRecoveryFixture.Hash;

    [Fact]
    public Task Sqlite_a_replaced_password_does_not_come_back() =>
        PasswordsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_replaced_password_does_not_come_back() =>
        PasswordsAsync(postgres: true);

    [Fact]
    public Task Sqlite_the_factors_that_were_replaced_are_reset_once_in_a_run() =>
        FactorsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_the_factors_that_were_replaced_are_reset_once_in_a_run() =>
        FactorsAsync(postgres: true);

    [Fact]
    public Task Sqlite_a_password_that_cannot_be_read_is_deleted() =>
        UnreadablePasswordsAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_password_that_cannot_be_read_is_deleted() =>
        UnreadablePasswordsAsync(postgres: true);

    [Fact]
    public Task Sqlite_a_participant_that_refuses_fails_the_step_by_name() =>
        RefusesAsync(postgres: false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task Postgres_a_participant_that_refuses_fails_the_step_by_name() =>
        RefusesAsync(postgres: true);

    // Data Protection reports a key store that does not answer as a value it
    // cannot decrypt, with the cause inside.
    [Fact]
    public async Task A_key_store_that_does_not_answer_deletes_no_password()
    {
        await using ServiceProvider ring = new ServiceCollection()
            .AddDataProtection()
            .AddKeyManagementOptions(options =>
                options.XmlRepository = new AwayKeys()
            )
            .Services.BuildServiceProvider();
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        AuthenticationSubject subject = await f.AddPasswordAsync("alice");
        f.State.Ring = new DataProtectionAuthenticationStateProtector(
            ring.GetRequiredService<IDataProtectionProvider>()
        );

        CryptographicException error =
            await Assert.ThrowsAnyAsync<CryptographicException>(() =>
                f.RunAsync("passwords", Passwords(subject))
            );

        Assert.IsType<IOException>(error.GetBaseException());
        Assert.Equal(1, await f.CountAsync<AuthenticationPasswordRecord>());
    }

    // The product row fails when the store saves it, after the participant
    // returned, and the one next to it is innocent.
    [Fact]
    public async Task A_row_of_a_participant_that_fails_names_that_participant()
    {
        var id = Guid.NewGuid();
        await using var f = new AuthenticationRecoveryFixture(more: services =>
            services
                .AddSingleton<IPasswordWriteParticipant<RecoveryStoresContext>>(
                    new InnocentEpochs()
                )
                .AddSingleton<IPasswordWriteParticipant<RecoveryStoresContext>>(
                    new RecoveryEpochs { FixedId = id }
                )
        );
        await f.InitializeAsync();
        AuthenticationSubject subject = await f.AddPasswordAsync("alice");

        RecoveryStepResult result = await f.RunAsync(
            "passwords",
            Passwords(subject)
        );

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal(
            1,
            result.Counts["refused by " + typeof(RecoveryEpochs).FullName]
        );
    }

    [Fact]
    public async Task An_account_that_cannot_be_read_keeps_its_factors_and_is_counted()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        AuthenticationSubject lost = await f.AddAccountAsync("alice");
        AuthenticationSubject kept = await f.AddAccountAsync("bob");
        f.State.LostPurposes.Add(
            "account:" + AuthenticationRules.SubjectKey(lost)
        );

        RecoveryStepResult result = await f.RunAsync(
            "factors",
            new FakeRecoveryContext
            {
                History =
                [
                    new SubjectToSecure(lost, false, FactorResetScope.All),
                    new SubjectToSecure(kept, false, FactorResetScope.All),
                ],
            }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(1, result.Counts["unreadable"]);
        Assert.Equal(1, result.Counts["reset"]);
    }

    [Theory]
    [InlineData("passwords")]
    [InlineData("factors")]
    public async Task A_copy_and_a_run_without_a_history_decrypt_nothing(
        string step
    )
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        RecoveryEvent[] history =
        [
            new SubjectToSecure(
                await f.AddPasswordAsync("alice"),
                true,
                FactorResetScope.All
            ),
        ];
        int reads = f.State.Reads;
        foreach (
            FakeRecoveryContext run in new FakeRecoveryContext[]
            {
                new() { History = history, Purpose = RecoveryPurpose.Copy },
                new() { History = history, NoHistory = true },
            }
        )
        {
            RecoveryStepResult result = await f.RunAsync(step, run);

            Assert.Equal(RecoveryOutcome.Done, result.Outcome);
            Assert.All(result.Counts.Values, count => Assert.Equal(0, count));
        }

        Assert.Equal(reads, f.State.Reads);
    }

    [Fact]
    public async Task The_newest_sign_in_event_answers_for_the_accounts()
    {
        await using var f = new AuthenticationRecoveryFixture();
        await f.InitializeAsync();
        Assert.Null(await f.NewestRowAsync("factors"));
        await f.AddAccountAsync("alice");
        DateTimeOffset newest = f.Clock.GetUtcNow();
        f.Clock.Advance(TimeSpan.FromHours(-1));
        await f.AddAccountAsync("bob");

        Assert.Equal(newest, await f.NewestRowAsync("factors"));
    }

    private static async Task PasswordsAsync(bool postgres)
    {
        var epochs = new RecoveryEpochs();
        await using var f = new AuthenticationRecoveryFixture(
            postgres,
            services =>
                services.AddSingleton<
                    IPasswordWriteParticipant<RecoveryStoresContext>
                >(epochs)
        );
        await f.InitializeAsync();
        AuthenticationSubject alice = await f.AddPasswordAsync("alice");
        AuthenticationSubject bob = await f.AddPasswordAsync("bob");
        AuthenticationSubject empty = await f.AddAccountAsync("carol");
        AuthenticationSubject later = new("cloud", TestUserIds.Of("later"));
        AuthenticationAccount before = (await f.AccountAsync(alice))!;
        epochs.Writes = 0;
        RecoveryEvent[] history =
        [
            new SubjectToSecure(alice, true, FactorResetScope.None),
            new ApiKeyRevoked("key"),
            new SubjectToSecure(later, true, FactorResetScope.None),
            new SubjectToSecure(alice, true, FactorResetScope.Totp),
            new SubjectToSecure(empty, true, FactorResetScope.None),
            new SubjectToSecure(bob, false, FactorResetScope.Totp),
        ];
        var dry = new FakeRecoveryContext { History = history, Apply = false };

        RecoveryStepResult counted = await f.RunAsync("passwords", dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(0, dry.Continued);
        Assert.Equal(0, epochs.Writes);
        Assert.Equal(Hash, (await f.PasswordAsync(alice))!.Hash);

        var run = new FakeRecoveryContext { History = history };
        RecoveryStepResult result = await f.RunAsync("passwords", run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(counted.Counts, result.Counts);
        Assert.Equal(1, result.Counts["replaced"]);
        Assert.Equal(0, result.Counts["removed"]);
        Assert.Equal(1, result.Counts["unknown"]);
        Assert.Equal(1, result.Counts["without password"]);
        Assert.Equal(1, run.Continued);
        Assert.Equal(1, epochs.Writes);
        string random = (await f.PasswordAsync(alice))!.Hash;
        Assert.NotEqual(Hash, random);
        Assert.True(new FastPasswordHasher().IsSupportedHash(random));
        Assert.Equal(Hash, (await f.PasswordAsync(bob))!.Hash);
        // Neither the unknown person nor the one without a password got one.
        Assert.Null(await f.AccountAsync(later));
        Assert.Null(await f.PasswordAsync(empty));
        AuthenticationAccount after = (await f.AccountAsync(alice))!;
        Assert.Equal(before.CredentialVersion + 1, after.CredentialVersion);
        Assert.Equal(before.SecurityVersion + 1, after.SecurityVersion);
        Assert.Equal(
            1,
            await f.CountAsync<AuthenticationAuditRecord>(row =>
                row.EventCode == "Authentication.PasswordSet"
                && row.ActorKey == "ops:restore"
            )
        );

        // The import of the old system finds the place taken.
        Assert.Equal(
            PasswordWriteStatus.Present,
            await f.WriteAsync(
                new(alice, PasswordWriteKind.Import, Hash, f.Clock.GetUtcNow())
                {
                    OnlyIfAbsent = true,
                }
            )
        );
        Assert.Equal(random, (await f.PasswordAsync(alice))!.Hash);
    }

    private static async Task FactorsAsync(bool postgres)
    {
        await using var f = new AuthenticationRecoveryFixture(postgres);
        await f.InitializeAsync();
        AuthenticationSubject alice = await f.AddAccountAsync("alice");
        AuthenticationSubject bob = await f.AddAccountAsync("bob");
        AuthenticationSubject later = new("cloud", TestUserIds.Of("later"));
        RecoveryEvent[] first =
        [
            new SubjectToSecure(alice, false, FactorResetScope.Totp),
            new SubjectToSecure(alice, true, FactorResetScope.Totp),
            new SubjectToSecure(bob, true, FactorResetScope.None),
            new SubjectToSecure(later, false, FactorResetScope.All),
        ];
        RecoveryEvent[] history =
        [
            .. first,
            new SubjectToSecure(alice, false, FactorResetScope.Passkeys),
        ];
        var dry = new FakeRecoveryContext { History = history, Apply = false };

        RecoveryStepResult counted = await f.RunAsync("factors", dry);

        Assert.Equal(RecoveryOutcome.WouldChange, counted.Outcome);
        Assert.Equal(2, counted.Counts["reset"]);
        Assert.Equal(1, counted.Counts["unknown"]);
        Assert.Equal(0, dry.Continued);
        Assert.NotNull((await f.AccountAsync(alice))!.Totp);

        // The run stops before the second reset, and goes on with its id.
        var id = Guid.NewGuid();
        await Assert.ThrowsAsync<RecoveryLeaseLostException>(() =>
            f.RunAsync(
                "factors",
                new FakeRecoveryContext
                {
                    Run = id,
                    History = history,
                    LoseLeaseAt = 2,
                }
            )
        );
        AuthenticationAccount stopped = (await f.AccountAsync(alice))!;
        Assert.Null(stopped.Totp);
        Assert.Single(stopped.Passkeys);
        Assert.Equal(1, stopped.CredentialVersion);

        RecoveryStepResult result = await f.RunAsync(
            "factors",
            new FakeRecoveryContext { Run = id, History = history }
        );

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(counted.Counts, result.Counts);
        AuthenticationAccount secured = (await f.AccountAsync(alice))!;
        Assert.Empty(secured.Passkeys);
        // One more reset, not two: the first one is not repeated.
        Assert.Equal(2, secured.CredentialVersion);
        Assert.Equal(
            0,
            await f.CountAsync<AuthenticationCredentialRecord>(row =>
                row.AccountKey == AuthenticationRules.SubjectKey(alice)
            )
        );
        Assert.Equal(
            2,
            await f.CountAsync<AuthenticationAuditRecord>(row =>
                row.EventCode == "Authentication.FactorsReset"
                && row.ActorKey == "ops:restore"
            )
        );
        // Nothing was named for the other person, and nobody was created.
        AuthenticationAccount untouched = (await f.AccountAsync(bob))!;
        Assert.NotNull(untouched.Totp);
        Assert.Equal(0, untouched.CredentialVersion);
        Assert.Null(await f.AccountAsync(later));
    }

    private static async Task UnreadablePasswordsAsync(bool postgres)
    {
        var epochs = new RecoveryEpochs();
        await using var f = new AuthenticationRecoveryFixture(
            postgres,
            services =>
                services.AddSingleton<
                    IPasswordWriteParticipant<RecoveryStoresContext>
                >(epochs)
        );
        await f.InitializeAsync();
        AuthenticationSubject account = await f.AddPasswordAsync("alice");
        AuthenticationSubject hash = await f.AddPasswordAsync("bob");
        AuthenticationSubject other = await f.AddPasswordAsync("carol");
        f.State.LostPurposes.UnionWith([
            "account:" + AuthenticationRules.SubjectKey(account),
            "password:" + AuthenticationRules.SubjectKey(hash),
        ]);
        epochs.Writes = 0;
        RecoveryEvent[] history =
        [
            new SubjectToSecure(account, true, FactorResetScope.None),
            new SubjectToSecure(hash, true, FactorResetScope.None),
        ];

        RecoveryStepResult counted = await f.RunAsync(
            "passwords",
            new FakeRecoveryContext { History = history, Apply = false }
        );

        Assert.Equal(2, counted.Counts["removed"]);
        Assert.Equal(3, await f.CountAsync<AuthenticationPasswordRecord>());

        var run = new FakeRecoveryContext { History = history };
        RecoveryStepResult result = await f.RunAsync("passwords", run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(counted.Counts, result.Counts);
        Assert.Equal(2, run.Continued);
        Assert.Equal(0, epochs.Writes);
        Assert.Equal(Hash, (await f.PasswordAsync(other))!.Hash);
        Assert.Equal(1, await f.CountAsync<AuthenticationPasswordRecord>());
        Assert.Equal(3, await f.CountAsync<AuthenticationAccountRecord>());
        // A second run finds an account without a password.
        Assert.Equal(
            2,
            (await f.RunAsync("passwords", run)).Counts["without password"]
        );
    }

    private static async Task RefusesAsync(bool postgres)
    {
        var epochs = new RecoveryEpochs();
        await using var f = new AuthenticationRecoveryFixture(
            postgres,
            services =>
                services.AddSingleton<
                    IPasswordWriteParticipant<RecoveryStoresContext>
                >(epochs)
        );
        await f.InitializeAsync();
        AuthenticationSubject first = await f.AddPasswordAsync("alice");
        AuthenticationSubject second = await f.AddPasswordAsync("bob");
        epochs.Refuse = second;
        FakeRecoveryContext run = Passwords(first, second);

        RecoveryStepResult result = await f.RunAsync("passwords", run);

        Assert.Equal(RecoveryOutcome.Failed, result.Outcome);
        Assert.Equal(1, result.Counts["replaced"]);
        Assert.Equal(
            1,
            result.Counts["refused by " + typeof(RecoveryEpochs).FullName]
        );
        // The text of the product names the person; the result does not.
        Assert.DoesNotContain(result.Counts.Keys, name =>
            name.Contains(
                second.UserId.ToString(),
                StringComparison.OrdinalIgnoreCase
            )
            || name.Contains(
                AuthenticationRules.SubjectKey(second),
                StringComparison.OrdinalIgnoreCase
            )
        );
        Assert.Equal(Hash, (await f.PasswordAsync(second))!.Hash);

        // The product is repaired and the run goes on.
        epochs.Refuse = null;
        result = await f.RunAsync("passwords", run);

        Assert.Equal(RecoveryOutcome.Done, result.Outcome);
        Assert.Equal(2, result.Counts["replaced"]);
        Assert.NotEqual(Hash, (await f.PasswordAsync(second))!.Hash);
    }

    private static FakeRecoveryContext Passwords(
        params AuthenticationSubject[] subjects
    ) =>
        new()
        {
            History =
            [
                .. subjects.Select(subject => new SubjectToSecure(
                    subject,
                    true,
                    FactorResetScope.None
                )),
            ],
        };

    private sealed class AwayKeys : IXmlRepository
    {
        public IReadOnlyCollection<XElement> GetAllElements() =>
            throw new IOException("The key store is away.");

        public void StoreElement(XElement element, string friendlyName) =>
            throw new IOException("The key store is away.");
    }

    // What a product ties to the password: a row for each write.
    private sealed class RecoveryEpochs
        : IPasswordWriteParticipant<RecoveryStoresContext>
    {
        public int Writes { get; set; }

        public AuthenticationSubject? Refuse { get; set; }

        // A second row with the same key fails when the store saves it.
        public Guid? FixedId { get; init; }

        public Task OnWritingAsync(
            RecoveryStoresContext context,
            PasswordWriteNotice write,
            CancellationToken cancellationToken
        )
        {
            Writes++;
            context.Add(
                new ProductEpochRecord
                {
                    Id = FixedId ?? Guid.NewGuid(),
                    AccountKey = AuthenticationRules.SubjectKey(write.Subject),
                }
            );
            return write.Subject == Refuse
                ? throw new InvalidOperationException(
                    "No epoch for " + write.Subject.UserId
                )
                : Task.CompletedTask;
        }
    }

    private sealed class InnocentEpochs
        : IPasswordWriteParticipant<RecoveryStoresContext>
    {
        public Task OnWritingAsync(
            RecoveryStoresContext context,
            PasswordWriteNotice write,
            CancellationToken cancellationToken
        )
        {
            context.Add(new ProductEpochRecord { Id = Guid.NewGuid() });
            return Task.CompletedTask;
        }
    }
}
