using System.Data.Common;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// The statements a login saves: the credential index left alone by a commit
// that keeps the account's passkey and device key ids.
public sealed class LoginRoundTripTests
{
    [Fact]
    public async Task ACommitKeepingTheCredentialIdsLeavesTheIndexAlone()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var commands = new CredentialCommands();
        var store = new EfStrongAuthenticationStore<PasswordContext>(
            new PasswordContextFactory(
                new DbContextOptionsBuilder<PasswordContext>()
                    .UseSqlite("Data Source=" + f.Path + ";Pooling=False")
                    .AddInterceptors(commands)
                    .Options
            ),
            f.StateProtector
        );
        IAccountCommitStore shortcut = store;
        DateTimeOffset now = f.Clock.GetUtcNow();
        AuthenticationAccount created = AuthenticationRules.Empty(
            f.Subject
        ) with
        {
            Passkeys = [Passkey("passkey-1", now)],
        };
        Assert.True(
            await store.TryCommitAsync(
                new(
                    created,
                    -1,
                    null,
                    now,
                    5,
                    "Authentication.PasskeyEnrolled"
                ),
                default
            )
        );
        Assert.True(await IndexedAsync(f, "passkey-1"));

        AuthenticationAccount stored = (
            await store.ReadAsync(f.Subject, default)
        )!;
        commands.Clear();
        Assert.True(
            await shortcut.TryCommitAsync(
                new(
                    stored with
                    {
                        Passkeys = [stored.Passkeys[0] with { SignCount = 7 }],
                    },
                    stored.Version,
                    null,
                    now,
                    5,
                    "Authentication.Verified"
                ),
                true,
                default
            )
        );
        Assert.Equal(0, commands.Count);
        Assert.True(await IndexedAsync(f, "passkey-1"));

        // The public commit still rewrites the index, and so does a
        // shortcut commit that changes the ids.
        stored = (await store.ReadAsync(f.Subject, default))!;
        Assert.True(
            await store.TryCommitAsync(
                new(
                    stored,
                    stored.Version,
                    null,
                    now,
                    5,
                    "Authentication.Verified"
                ),
                default
            )
        );
        Assert.NotEqual(0, commands.Count);
        stored = (await store.ReadAsync(f.Subject, default))!;
        Assert.True(
            await shortcut.TryCommitAsync(
                new(
                    stored with
                    {
                        Passkeys = [Passkey("passkey-2", now)],
                    },
                    stored.Version,
                    null,
                    now,
                    5,
                    "Authentication.PasskeyEnrolled"
                ),
                false,
                default
            )
        );
        Assert.False(await IndexedAsync(f, "passkey-1"));
        Assert.True(await IndexedAsync(f, "passkey-2"));
    }

    // A step-up and its redemption: two commits, neither of which touches the
    // index rows.
    [Theory]
    [InlineData(StrongAuthenticationMethods.Totp)]
    [InlineData(StrongAuthenticationMethods.DeviceKey)]
    public async Task AStepUpAndItsRedemptionLeaveTheIndexAlone(
        StrongAuthenticationMethods method
    )
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        DeviceKeyChallenge enroll =
            await h.Service.BeginDeviceKeyEnrollmentAsync("iPhone");
        await h.Service.CompleteDeviceKeyEnrollmentAsync(
            enroll.ChallengeId,
            DeviceKeyHarness.PublicKey(key),
            DeviceKeyHarness.Sign(key, enroll)
        );
        string secret = Totp.CreateSecret();
        AuthenticationAccount account = await h.AccountAsync();
        Assert.True(
            await h.F.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Totp = new(
                            "totp",
                            "Authenticator",
                            secret,
                            0,
                            h.F.Clock.GetUtcNow()
                        ),
                    },
                    account.Version,
                    null,
                    h.F.Clock.GetUtcNow(),
                    5,
                    "Authentication.TotpEnrolled"
                ),
                default
            )
        );

        h.F.Commands.Clear();
        AuthenticationTicket ticket;
        if (method == StrongAuthenticationMethods.Totp)
        {
            AuthenticationOptions begun =
                await h.Service.BeginVerificationAsync(method);
            ticket = await h.Service.CompleteVerificationAsync(
                begun.ChallengeId,
                h.F.Code(secret)
            );
        }
        else
        {
            DeviceKeyChallenge begun =
                await h.Service.BeginDeviceKeyStepUpAsync(
                    DeviceKeyHarness.KeyId(key)
                );
            ticket = await h.Service.CompleteDeviceKeyStepUpAsync(
                begun.ChallengeId,
                DeviceKeyHarness.Sign(key, begun)
            );
        }
        await h.Service.RedeemAsync(
            ticket.Token,
            h.F.Subject,
            AuthenticationPurpose.StepUp
        );

        Assert.Equal(2, h.F.Commands.Of("UPDATE", "\"ProtectedPayload\""));
        Assert.Equal(0, h.F.Commands.Of("", "authentication_credentials"));
        await using StrongAuthenticationTests.AuthenticationContext context =
            h.F.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context.Set<AuthenticationCredentialRecord>().CountAsync()
        );
    }

    private static PasskeyCredential Passkey(string id, DateTimeOffset now) =>
        new(
            id,
            "Key",
            "public",
            now,
            0,
            [],
            true,
            false,
            false,
            "attestation",
            "client-data"
        );

    private static async Task<bool> IndexedAsync(PasswordFixture f, string id)
    {
        string hash = AuthenticationRules.Hash(id);
        await using PasswordContext context = f.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationCredentialRecord>()
            .AnyAsync(row => row.CredentialHash == hash);
    }

    private sealed class CredentialCommands : DbCommandInterceptor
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
            Record(command);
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
            Record(command);
            return base.NonQueryExecutingAsync(
                command,
                eventData,
                result,
                cancellationToken
            );
        }

        private void Record(DbCommand command)
        {
            if (
                command.CommandText.Contains(
                    "authentication_credentials",
                    StringComparison.Ordinal
                )
            )
            {
                Interlocked.Increment(ref _count);
            }
        }
    }
}
