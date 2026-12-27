using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// RemoveFactorAsync with the question about another way to sign in.
public sealed class LastLoginMethodTests
{
    [Fact]
    public async Task OnlyTheLastPasskeyAsksForAnotherLoginMethod()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();
        int asked = 0;
        Task<bool> Never(CancellationToken _)
        {
            asked++;
            return Task.FromResult(false);
        }

        await f.Service.RemoveFactorAsync("key-1", Never);
        Assert.Equal(0, asked);

        // Refused: the account is as it was, codes and versions included.
        AuthenticationAccount before = await AccountAsync(f);
        Assert.Equal(
            "Authentication.LastLoginMethod",
            await CodeAsync(() => f.Service.RemoveFactorAsync("key-2", Never))
        );
        Assert.Equal(1, asked);
        AuthenticationAccount after = await AccountAsync(f);
        Assert.Equal(before.Version, after.Version);
        Assert.Equal(before.CredentialVersion, after.CredentialVersion);
        Assert.Equal<string>(before.RecoveryHashes, after.RecoveryHashes);
        Assert.Equal("key-2", Assert.Single(after.Passkeys).Id);

        // A second factor is no way in: nothing to ask.
        await f.Service.RemoveFactorAsync(after.Totp!.Id, Never);
        Assert.Equal(1, asked);

        await f.Service.RemoveFactorAsync("key-2", _ => Task.FromResult(true));
        Assert.Empty((await AccountAsync(f)).Passkeys);
    }

    [Fact]
    public async Task ADeviceKeyLeavesWithoutAQuestion()
    {
        await using var h = new DeviceKeyHarness();
        await h.InitializeAsync();
        using ECDsa key = h.NewKey();
        await h.EnrollAsync(key);
        h.Elevate();
        h.F.Authority.Policy = h.F.Authority.Policy with
        {
            RequireEnrolledFactor = false,
        };

        await h.Service.RemoveFactorAsync(DeviceKeyHarness.KeyId(key), _ =>
            throw new InvalidOperationException("asked")
        );

        Assert.Empty((await h.AccountAsync()).DeviceKeys);
    }

    [Fact]
    public async Task TheOverloadWithoutTheQuestionRemovesTheLastPasskey()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();

        // The literal default keeps meaning the cancellation token.
        await f.Service.RemoveFactorAsync("key-1", default);
        await f.Service.RemoveFactorAsync("key-2");

        Assert.Empty((await AccountAsync(f)).Passkeys);
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            f.Service.RemoveFactorAsync("key-1", null!)
        );
    }

    [Fact]
    public async Task TheOtherRefusalsAnswerBeforeTheQuestion()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();
        await f.Service.RemoveFactorAsync("key-1");
        await f.Service.RemoveFactorAsync((await AccountAsync(f)).Totp!.Id);
        Task Remove() =>
            f.Service.RemoveFactorAsync("key-2", _ =>
                throw new InvalidOperationException("asked")
            );

        f.Authority.Policy = f.Authority.Policy with
        {
            RequireEnrolledFactor = true,
        };
        Assert.Equal("Authentication.FactorRequired", await CodeAsync(Remove));

        f.Clock.Advance(TimeSpan.FromHours(1));
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(Remove)
        );
    }

    [Fact]
    public async Task AQuestionThatFailsChangesNothing()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();
        await f.Service.RemoveFactorAsync("key-1");
        long version = (await AccountAsync(f)).Version;

        await Assert.ThrowsAsync<TimeoutException>(() =>
            f.Service.RemoveFactorAsync("key-2", _ =>
                throw new TimeoutException()
            )
        );

        AuthenticationAccount account = await AccountAsync(f);
        Assert.Equal(version, account.Version);
        Assert.Single(account.Passkeys);
    }

    [Fact]
    public async Task AnAccountThatChangesDuringTheQuestionIsAConflict()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();
        await f.Service.RemoveFactorAsync("key-1");

        Assert.Equal(
            "Authentication.Conflict",
            await CodeAsync(() =>
                f.Service.RemoveFactorAsync("key-2", async token =>
                {
                    await f.Service.RenameFactorAsync("key-2", "Laptop", token);
                    return true;
                })
            )
        );
        Assert.Equal(
            "Laptop",
            Assert.Single((await AccountAsync(f)).Passkeys).Name
        );
    }

    // The replacement rule is met by the new TOTP, which is no way in.
    [Fact]
    public async Task ARecoverySessionKeepsTheLastPasskeyToo()
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync();
        await f.Service.RemoveFactorAsync("key-1");
        await f.Service.RemoveFactorAsync((await AccountAsync(f)).Totp!.Id);
        f.Clock.Advance(TimeSpan.FromDays(1));
        f.Authority.Actor = f.Authority.Actor with
        {
            AuthenticatedAt = f.Clock.GetUtcNow(),
            Assurance = AuthenticationAssurance.Recovery,
        };
        f.Authority.Policy = f.Authority.Policy with
        {
            RequiredAssurance = AuthenticationAssurance.Recovery,
        };
        Task Remove() =>
            f.Service.RemoveFactorAsync("key-2", _ => Task.FromResult(false));

        Assert.Equal("Authentication.FactorRequired", await CodeAsync(Remove));
        await f.EnrollTotpAsync();

        Assert.Equal("Authentication.LastLoginMethod", await CodeAsync(Remove));
        Assert.Single((await AccountAsync(f)).Passkeys);
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public Task TwoRemovalsAtOnceKeepTheLastPasskey() =>
        TwoRemovalsAsync(postgres: true);

    [Fact]
    public Task TwoRemovalsAtOnceKeepTheLastPasskeyOnSqlite() =>
        TwoRemovalsAsync(postgres: false);

    // Both requests read an account with two passkeys, so neither asks: the
    // version refuses the second, and its next try asks and is refused.
    private static async Task TwoRemovalsAsync(bool postgres)
    {
        await using StrongAuthenticationTests.AuthenticationFixture f =
            await SeededAsync(postgres);
        IStrongAuthenticationStore store = DispatchProxy.Create<
            IStrongAuthenticationStore,
            ReadTogetherStore
        >();
        ((ReadTogetherStore)store).Inner = f.Store;
        StrongAuthenticationService service = new(
            store,
            f.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = f.Subject.Authority,
                    Issuer = "Test product",
                    Methods = StrongAuthenticationMethods.Totp,
                }
            ),
            f.Clock
        );
        int asked = 0;
        Task<string?> RemoveAsync(string id) =>
            Task.Run(async () =>
            {
                try
                {
                    await service.RemoveFactorAsync(id, _ =>
                    {
                        Interlocked.Increment(ref asked);
                        return Task.FromResult(false);
                    });
                    return null;
                }
                catch (StrongAuthenticationException error)
                {
                    return error.Code;
                }
            });

        string?[] codes = await Task.WhenAll(
            RemoveAsync("key-1"),
            RemoveAsync("key-2")
        );

        Assert.Equal([null, "Authentication.Conflict"], codes.Order());
        Assert.Equal(0, asked);
        string left = Assert.Single((await AccountAsync(f)).Passkeys).Id;
        Assert.Equal(codes[0] is null ? "key-2" : "key-1", left);
        Assert.Equal("Authentication.LastLoginMethod", await RemoveAsync(left));
        Assert.Equal(1, asked);
        Assert.Single((await AccountAsync(f)).Passkeys);
    }

    // A TOTP, a recovery code and the passkeys key-1 and key-2, with a
    // current step-up and no policy that needs a factor.
    private static async Task<StrongAuthenticationTests.AuthenticationFixture> SeededAsync(
        bool postgres = false
    )
    {
        var f = new StrongAuthenticationTests.AuthenticationFixture(postgres);
        await f.InitializeAsync();
        (_, string secret) = await TrustedIdentityTests.SeedWithSecretAsync(f);
        await f.ElevateAsync(secret);
        f.Authority.Policy = f.Authority.Policy with
        {
            RequireEnrolledFactor = false,
        };
        return f;
    }

    private static async Task<AuthenticationAccount> AccountAsync(
        StrongAuthenticationTests.AuthenticationFixture f
    ) => (await f.Store.ReadAsync(f.Subject, default))!;

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;

    // Holds the first two reads of an account until both are done. Not
    // sealed: DispatchProxy derives from it.
    public class ReadTogetherStore : DispatchProxy
    {
        private readonly TaskCompletionSource _both = new(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        private int _reads;

        public IStrongAuthenticationStore Inner { get; set; } = null!;

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            object? result = method!.Invoke(Inner, args);
            return method.Name == nameof(IStrongAuthenticationStore.ReadAsync)
                ? HoldAsync((Task<AuthenticationAccount?>)result!)
                : result;
        }

        private async Task<AuthenticationAccount?> HoldAsync(
            Task<AuthenticationAccount?> read
        )
        {
            AuthenticationAccount? account = await read;
            if (Interlocked.Increment(ref _reads) >= 2)
            {
                _both.TrySetResult();
            }
            await _both.Task.WaitAsync(TimeSpan.FromSeconds(30));
            return account;
        }
    }
}
