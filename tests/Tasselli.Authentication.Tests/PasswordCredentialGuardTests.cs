using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The guards of PasswordCredentialService that refuse a caller before the
// hash is verified or written, and the full verification gate on each flow.
public sealed class PasswordCredentialGuardTests
{
    private const string NewPassword = "a different passphrase";

    [Fact]
    public async Task AChangeIsRefusedBeforeTheVerifyForBadInputOrABadActor()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();

        Assert.Equal(
            "Authentication.InvalidInput",
            (await ChangeRefusedAsync(f, "")).Code
        );
        AuthenticationActor actor = f.Authority.Actor;
        f.Authority.Actor = actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };
        Assert.Equal(
            ImpersonationActions.Password,
            Assert
                .IsType<ImpersonationRefusedError>(
                    (await ChangeRefusedAsync(f)).ClientError
                )
                .Action
        );
        f.Authority.Actor = actor with
        {
            Subject = new("other", f.Subject.UserId),
        };
        Assert.Equal(
            "Authentication.AccessDenied",
            (await ChangeRefusedAsync(f)).Code
        );
        await f.SessionActorAsync(AuthenticationAssurance.None);
        Assert.Equal(
            "Authentication.AccessDenied",
            (await ChangeRefusedAsync(f)).Code
        );
        Assert.Equal(0, f.Hasher.Verifies);
    }

    [Theory]
    [InlineData(
        PasswordCredentialOptions.VerifyMaximumLength,
        "Authentication.InvalidCredentials"
    )]
    [InlineData(
        PasswordCredentialOptions.VerifyMaximumLength + 1,
        "Authentication.InvalidInput"
    )]
    public async Task APasswordUpToTheVerifyCeilingIsCheckedAndOneMoreIsInvalidInput(
        int length,
        string code
    )
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        string password = new('p', length);

        Assert.Equal(code, (await ChangeRefusedAsync(f, password)).Code);
        Assert.Equal(
            code,
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.ReauthenticateAsync(password, null)
                )
            ).Code
        );
    }

    [Fact]
    public async Task AReauthenticationIsRefusedForAnImpersonationOrNoAssurance()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        f.Authority.Actor = f.Authority.Actor with
        {
            Impersonator = new(
                new("cloud", TestUserIds.Of("staff-1")),
                Guid.NewGuid()
            ),
        };

        Assert.Equal(
            ImpersonationActions.Password,
            Assert
                .IsType<ImpersonationRefusedError>(
                    (await ReauthenticateRefusedAsync(f)).ClientError
                )
                .Action
        );
        await f.SessionActorAsync(AuthenticationAssurance.None);
        Assert.Equal(
            "Authentication.PrimaryRequired",
            (await ReauthenticateRefusedAsync(f)).Code
        );
        Assert.Equal(0, f.Hasher.Verifies);
    }

    [Fact]
    public async Task AFullChangeLimitAnswersWithTheRetryAfterAndNoVerify()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.ReauthSubjectLimits = [new(TimeSpan.FromMinutes(1), 1)]
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        Assert.Equal(
            "Authentication.InvalidCredentials",
            (await ChangeRefusedAsync(f, "wrong password value")).Code
        );

        StrongAuthenticationException limited = await ChangeRefusedAsync(f);

        Assert.Equal("Authentication.AttemptsExceeded", limited.Code);
        Assert.Equal(60, limited.RetryAfterSeconds);
        Assert.Equal(1, f.Hasher.Verifies);
    }

    [Fact]
    public async Task APasswordChangedDuringTheChangeIsAConflict()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        string other = f.Hasher.Hash("another password");
        f.Hasher.OnVerify = () =>
        {
            f.Hasher.OnVerify = null;
            f.PasswordStore.WriteAsync(
                    new(
                        f.Subject,
                        PasswordWriteKind.Set,
                        other,
                        f.Clock.GetUtcNow()
                    )
                    {
                        ActorKey = "test:admin",
                    },
                    default
                )
                .GetAwaiter()
                .GetResult();
        };

        Assert.Equal(
            "Authentication.Conflict",
            (await ChangeRefusedAsync(f)).Code
        );
        Assert.Equal(
            other,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Hash
        );
    }

    [Fact]
    public async Task ASubjectOfAnotherAuthorityOrABadEffectIsRefused()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        var other = new AuthenticationSubject("other", f.Subject.UserId);
        string hash = f.Hasher.Hash(PasswordFixture.Password);

        Assert.Equal(
            "Authentication.AccessDenied",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.SetPasswordAsync(
                        other,
                        PasswordFixture.Password,
                        "test:admin"
                    )
                )
            ).Code
        );
        Assert.Equal(
            "Authentication.AccessDenied",
            (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    f.Passwords.HasPasswordAsync(other)
                )
            ).Code
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            "sessionEffect",
            () =>
                f.Passwords.SetPasswordAsync(
                    f.Subject,
                    PasswordFixture.Password,
                    "test:admin",
                    FactorChangeSessionEffect.RevokeOthers
                )
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>("mode", () =>
            f.Passwords.ImportAsync(
                f.Subject,
                hash,
                "test:admin",
                (PasswordImportMode)99
            )
        );
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(
            "replaceEffect",
            () =>
                f.Passwords.ImportAsync(
                    f.Subject,
                    hash,
                    "test:admin",
                    PasswordImportMode.Replace,
                    FactorChangeSessionEffect.RevokeOthers
                )
        );
        Assert.False(await f.Passwords.HasPasswordAsync(f.Subject));
    }

    // Each call waits out the verifier's fixed 5 second gate wait.
    [Fact]
    public async Task AFullGateThrottlesTheChangeTheReauthenticationAndTheSet()
    {
        await using var f = new PasswordFixture(configure: options =>
            options.MaximumConcurrentVerifications = 1
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        using var block = new ManualResetEventSlim(false);
        Task<PasswordLoginResult> holder;
        StrongAuthenticationException[] throttled;
        try
        {
            holder = await HoldGateAsync(f, block);
            throttled = await Task.WhenAll(
                ThrottledAsync(f, passwords =>
                    passwords.ChangePasswordAsync(
                        PasswordFixture.Password,
                        NewPassword,
                        null,
                        Guid.NewGuid()
                    )
                ),
                ThrottledAsync(f, passwords =>
                    passwords.ReauthenticateAsync(
                        PasswordFixture.Password,
                        null
                    )
                ),
                ThrottledAsync(f, passwords =>
                    passwords.SetPasswordAsync(
                        f.Subject,
                        NewPassword,
                        "test:admin"
                    )
                )
            );
        }
        finally
        {
            block.Set();
        }

        Assert.All(throttled, error =>
        {
            Assert.Equal("Authentication.AttemptsExceeded", error.Code);
            Assert.Equal(1, error.RetryAfterSeconds);
        });
        Assert.Equal(PasswordLoginStatus.Failed, (await holder).Status);
    }

    [Fact]
    public async Task AGateFilledAfterTheVerifyThrottlesTheChangeWithoutAWrite()
    {
        var check = new SeamCheck();
        await using var f = new PasswordFixture(
            configure: options => options.MaximumConcurrentVerifications = 1,
            more: services =>
                services.AddSingleton<IPasswordCandidateCheck>(check)
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        string seeded = (
            await f.PasswordStore.ReadAsync(f.Subject, default)
        )!.Hash;
        using var block = new ManualResetEventSlim(false);
        Task<PasswordLoginResult>? holder = null;
        check.OnCheck = async () =>
        {
            check.OnCheck = null;
            holder = await HoldGateAsync(f, block);
        };
        StrongAuthenticationException throttled;
        try
        {
            throttled = await ChangeRefusedAsync(f);
        }
        finally
        {
            block.Set();
        }

        Assert.Equal("Authentication.AttemptsExceeded", throttled.Code);
        Assert.Equal(1, throttled.RetryAfterSeconds);
        Assert.Equal(
            seeded,
            (await f.PasswordStore.ReadAsync(f.Subject, default))!.Hash
        );
        Assert.Equal(PasswordLoginStatus.Failed, (await holder!).Status);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyALimiterThatReleasesInParallelRunsBesideTheLogin(
        bool parallel
    )
    {
        var release = new TaskCompletionSource();
        var limiter = new ParallelLimiter(parallel, release.Task);
        await using var f = new PasswordFixture(more: services =>
            services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        // Ends the wait of the disposal when an assertion fails first.
        using var guard = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        using CancellationTokenRegistration ended = guard.Token.Register(() =>
            release.TrySetResult()
        );
        await using var read = new LoginRead();

        Task<PasswordLoginResult> login = f.Passwords.VerifyLoginAsync(
            new(
                "alice@example.com",
                PasswordFixture.Password,
                PasswordFixture.NewClient()
            ),
            read,
            default
        );
        await limiter.Started.WaitAsync(TimeSpan.FromSeconds(30));
        if (parallel)
        {
            // The result is there while the release still runs, and the
            // read waits for it.
            await login.WaitAsync(TimeSpan.FromSeconds(30));
            ValueTask disposed = read.DisposeAsync();
            Assert.False(disposed.IsCompleted);
            release.TrySetResult();
            await disposed;
        }
        else
        {
            Assert.False(login.IsCompleted);
            release.TrySetResult();
            await login.WaitAsync(TimeSpan.FromSeconds(30));
            Assert.Same(Task.CompletedTask, read.Release);
        }
        Assert.Equal(PasswordLoginStatus.Succeeded, (await login).Status);
        Assert.NotNull(read.Account);
    }

    [Fact]
    public async Task ARehashThatFindsTheGateFullIsSkippedAndTheLoginSucceeds()
    {
        var limiter = new SeamLimiter();
        await using var f = new PasswordFixture(
            configure: options => options.MaximumConcurrentVerifications = 1,
            more: services =>
                services.AddSingleton<IAuthenticationAttemptLimiter>(limiter)
        );
        await f.InitializeAsync();
        string weak = PasswordCredentialTests.Hash(
            PasswordFixture.Password,
            Isopoh.Cryptography.Argon2.Argon2Type.DataIndependentAddressing,
            memory: 4096,
            time: 1
        );
        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(
                f.Subject,
                weak,
                "lab:password-backfill"
            )
        );
        using var block = new ManualResetEventSlim(false);
        Task<PasswordLoginResult>? holder = null;
        limiter.OnRelease = async () =>
        {
            limiter.OnRelease = null;
            holder = await HoldGateAsync(f, block);
        };
        PasswordLoginResult result;
        PasswordCredential stored;
        try
        {
            result = await f.LoginAsync();
            stored = (await f.PasswordStore.ReadAsync(f.Subject, default))!;
        }
        finally
        {
            block.Set();
        }

        Assert.Equal(PasswordLoginStatus.Succeeded, result.Status);
        Assert.Equal(weak, stored.Hash);
        Assert.Equal(PasswordLoginStatus.Failed, (await holder!).Status);
    }

    // An unknown login that holds the only gate slot inside its verify until
    // block is set.
    private static async Task<Task<PasswordLoginResult>> HoldGateAsync(
        PasswordFixture f,
        ManualResetEventSlim block
    )
    {
        var entered = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        f.Hasher.OnVerify = () => entered.TrySetResult();
        f.Hasher.Block = block;
        Task<PasswordLoginResult> holder = Task.Run(async () =>
        {
            using IServiceScope scope = f.NewScope();
            return await scope
                .ServiceProvider.GetRequiredService<PasswordCredentialService>()
                .VerifyLoginAsync(
                    new(
                        "nobody@example.com",
                        PasswordFixture.Password,
                        PasswordFixture.NewClient()
                    )
                );
        });
        await Task.WhenAny(entered.Task, holder)
            .WaitAsync(TimeSpan.FromSeconds(30));
        Assert.True(entered.Task.IsCompleted);
        return holder;
    }

    private static async Task<StrongAuthenticationException> ThrottledAsync(
        PasswordFixture f,
        Func<PasswordCredentialService, Task> call
    )
    {
        using IServiceScope scope = f.NewScope();
        return await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            call(
                scope.ServiceProvider.GetRequiredService<PasswordCredentialService>()
            )
        );
    }

    private static Task<StrongAuthenticationException> ChangeRefusedAsync(
        PasswordFixture f,
        string currentPassword = PasswordFixture.Password
    ) =>
        Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ChangePasswordAsync(
                currentPassword,
                NewPassword,
                null,
                Guid.NewGuid()
            )
        );

    private static Task<StrongAuthenticationException> ReauthenticateRefusedAsync(
        PasswordFixture f
    ) =>
        Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ReauthenticateAsync(PasswordFixture.Password, null)
        );

    // Runs between the verify of a change and the hash of its new password.
    private sealed class SeamCheck : IPasswordCandidateCheck
    {
        public Func<Task>? OnCheck { get; set; }

        public async ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            if (OnCheck is { } onCheck)
            {
                await onCheck();
            }
            return true;
        }
    }

    // Admits every attempt; the release of a correct login runs between its
    // verify and its rehash.
    private sealed class SeamLimiter : IAuthenticationAttemptLimiter
    {
        public Func<Task>? OnRelease { get; set; }

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(Result.Success());

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) => OnRelease?.Invoke() ?? Task.CompletedTask;
    }
}
