using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Infrastructure.Security;

namespace Tasselli.Integrations.Tests;

// Section 3: the password and MFA policy come from IIdentityPolicyProvider,
// resolved per check; the options are only the default provider's input.
public sealed class IdentityPolicyProviderTests
{
    private static readonly PasswordPolicy Eight = new(8, 10);

    [Theory]
    [InlineData("abcdefgh", PasswordPolicyResult.Accepted)]
    [InlineData("abcdefg", PasswordPolicyResult.TooShort)]
    [InlineData("abcdefghijk", PasswordPolicyResult.TooLong)]
    // Eight astral characters are 16 UTF-16 units and 8 scalar values.
    [InlineData(
        "\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600",
        PasswordPolicyResult.Accepted
    )]
    [InlineData(
        "\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600",
        PasswordPolicyResult.TooShort
    )]
    // Ten astral characters are 20 UTF-16 units, twice the maximum, and 10
    // scalar values.
    [InlineData(
        "\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600",
        PasswordPolicyResult.Accepted
    )]
    [InlineData(
        "\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600\U0001F600",
        PasswordPolicyResult.TooLong
    )]
    // A combining mark is a scalar value of its own (no normalization).
    [InlineData("abcdefgé", PasswordPolicyResult.Accepted)]
    [InlineData("abcdefé", PasswordPolicyResult.Accepted)]
    [InlineData("abcdeé", PasswordPolicyResult.TooShort)]
    [InlineData("", PasswordPolicyResult.TooShort)]
    [InlineData(null, PasswordPolicyResult.TooShort)]
    public void LengthCountsUnicodeScalarValues(
        string? candidate,
        PasswordPolicyResult expected
    ) =>
        Assert.Equal(expected, PasswordPolicyChecker.Measure(candidate, Eight));

    [Theory]
    [InlineData("abcdefgh", 1)]
    [InlineData("abcdEFGH", 2)]
    [InlineData("abcdEF12", 3)]
    [InlineData("abcdEF1!", 4)]
    [InlineData("abcdéÉ!!", 3)]
    [InlineData("12345678", 1)]
    public void CharacterClassesAreLowerUpperDigitAndOther(
        string candidate,
        int classes
    )
    {
        for (int minimum = 0; minimum <= 4; minimum++)
        {
            Assert.Equal(
                classes >= minimum
                    ? PasswordPolicyResult.Accepted
                    : PasswordPolicyResult.TooFewCharacterClasses,
                PasswordPolicyChecker.Measure(
                    candidate,
                    Eight with
                    {
                        MinimumCharacterClasses = minimum,
                    }
                )
            );
        }
    }

    [Fact]
    public async Task CandidateChecksRunInOrderAfterThePolicyAndStopAtTheFirstRefusal()
    {
        var calls = new List<string>();
        var first = new RecordingCheck("first", true, calls);
        var refusing = new RecordingCheck("refusing", false, calls);
        var never = new RecordingCheck("never", true, calls);
        PasswordPolicyChecker checker = new(
            new FixedProvider(new(8, 64)),
            new SummaryStore(),
            [first, refusing, never],
            "test-product"
        );
        AuthenticationSubject subject = new("cloud", TestUserIds.Of("user-1"));

        Assert.Equal(
            PasswordPolicyResult.TooShort,
            await checker.CheckAsync(subject, "short")
        );
        Assert.Empty(calls);
        Assert.Equal(
            PasswordPolicyResult.Rejected,
            await checker.CheckAsync(subject, "long enough value")
        );
        Assert.Equal(["first", "refusing"], calls);
        IdentityPolicyContext context = Assert.Single(
            first.Contexts.Distinct()
        );
        Assert.Equal(subject, context.Subject);
        Assert.Equal("test-product", context.ApplicationId);
        Assert.Equal(StrongAuthenticationMethods.Totp, context.EnrolledFactors);
        Assert.Equal("[identity policy context]", context.ToString());
    }

    [Theory]
    [InlineData(7, 10, 0, 60)]
    [InlineData(65, 128, 0, 60)]
    [InlineData(12, 11, 0, 60)]
    [InlineData(12, 257, 0, 60)]
    [InlineData(12, 128, 5, 60)]
    [InlineData(12, 128, -1, 60)]
    [InlineData(12, 128, 0, 59)]
    [InlineData(12, 128, 0, 86401)]
    public async Task AnInvalidPasswordPolicyFailsTheCheck(
        int minimum,
        int maximum,
        int classes,
        int changeSeconds
    )
    {
        PasswordPolicyChecker checker = new(
            new FixedProvider(
                new(minimum, maximum)
                {
                    MinimumCharacterClasses = classes,
                    ChangeSessionLifetime = TimeSpan.FromSeconds(changeSeconds),
                }
            ),
            new SummaryStore(),
            [],
            "test-product"
        );

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                checker.CheckAsync(null, "long enough value")
            );
        Assert.Equal(
            "The identity policy provider returned an invalid policy.",
            error.Message
        );
    }

    [Theory]
    [InlineData(64, 64, 0, 3600)]
    [InlineData(8, 256, 0, 3600)]
    [InlineData(12, 128, 4, 3600)]
    [InlineData(12, 128, 0, 60)]
    [InlineData(12, 128, 0, 86400)]
    public void APasswordPolicyAtTheBoundsIsValid(
        int minimum,
        int maximum,
        int classes,
        int changeSeconds
    )
    {
        PasswordPolicy policy = new(minimum, maximum)
        {
            MinimumCharacterClasses = classes,
            ChangeSessionLifetime = TimeSpan.FromSeconds(changeSeconds),
        };

        Assert.Same(policy, IdentityPolicyRules.Check(policy));
    }

    [Theory]
    [InlineData(60)]
    [InlineData(86400)]
    public void AnMfaPolicyAtTheSetupLifetimeBoundsIsValid(int setupSeconds)
    {
        MfaPolicy policy = new()
        {
            SetupSessionLifetime = TimeSpan.FromSeconds(setupSeconds),
        };

        Assert.Same(policy, IdentityPolicyRules.Check(policy));
    }

    [Fact]
    public async Task AThrowingProviderOrCheckFailsTheWrite()
    {
        await using var f = new PasswordFixture(more: services =>
            services.AddScoped<IIdentityPolicyProvider>(_ => new FixedProvider(
                null
            ))
        );
        await f.InitializeAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            f.Passwords.SetPasswordAsync(
                f.Subject,
                PasswordFixture.Password,
                "test:admin"
            )
        );

        await using var g = new PasswordFixture(more: services =>
            services.AddSingleton<IPasswordCandidateCheck>(new ThrowingCheck())
        );
        await g.InitializeAsync();
        await Assert.ThrowsAsync<TimeoutException>(() =>
            g.Passwords.SetPasswordAsync(
                g.Subject,
                PasswordFixture.Password,
                "test:admin"
            )
        );
        Assert.False(await g.Passwords.HasPasswordAsync(g.Subject));
    }

    [Fact]
    public async Task AnAllowedSecondFactorLowersTheDefaultMinimumToEight()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        PasswordPolicyChecker checker =
            f.Services.GetRequiredService<PasswordPolicyChecker>();

        Assert.Equal(12, (await checker.PolicyAsync(null)).MinimumLength);
        Assert.Equal(12, (await checker.PolicyAsync(f.Subject)).MinimumLength);
        await Assert.ThrowsAnyAsync<StrongAuthenticationException>(() =>
            f.Passwords.SetPasswordAsync(f.Subject, "eight ch", "test:admin")
        );

        await f.SeedAsync();
        await EnrollTotpAsync(f);
        using IServiceScope next = f.NewScope();
        Assert.Equal(
            8,
            (
                await next
                    .ServiceProvider.GetRequiredService<PasswordPolicyChecker>()
                    .PolicyAsync(f.Subject)
            ).MinimumLength
        );
        await next
            .ServiceProvider.GetRequiredService<PasswordCredentialService>()
            .SetPasswordAsync(f.Subject, "eight ch", "test:admin");
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync(password: "eight ch")).Status
        );
    }

    [Fact]
    public async Task AFactorOutsideAllowedFactorsKeepsTheLongerMinimum()
    {
        await using var f = new PasswordFixture(more: services =>
            services.Configure<TasselliIdentityOptions>(options =>
                options.Mfa.AllowedFactors = StrongAuthenticationMethods.Passkey
            )
        );
        await f.InitializeAsync();
        await f.SeedAsync();
        await EnrollTotpAsync(f);
        using IServiceScope next = f.NewScope();

        Assert.Equal(
            12,
            (
                await next
                    .ServiceProvider.GetRequiredService<PasswordPolicyChecker>()
                    .PolicyAsync(f.Subject)
            ).MinimumLength
        );
    }

    [Fact]
    public async Task TheSecondFactorMinimumIsClampedNotValidatedAgainstMinimumLength()
    {
        await using var f = new PasswordFixture(configure: options =>
        {
            options.MinimumLength = 10;
            options.MinimumLengthWithSecondFactor = 20;
        });
        await f.InitializeAsync();
        await f.SeedAsync();
        await EnrollTotpAsync(f);
        using IServiceScope next = f.NewScope();

        Assert.Equal(
            10,
            (
                await next
                    .ServiceProvider.GetRequiredService<PasswordPolicyChecker>()
                    .PolicyAsync(f.Subject)
            ).MinimumLength
        );
    }

    [Fact]
    public void NewOptionsAreCheckedOnlyAgainstFixedBounds()
    {
        static bool Valid(Action<PasswordCredentialOptions> configure)
        {
            var options = new PasswordCredentialOptions();
            configure(options);
            return options.IsValid();
        }

        Assert.True(Valid(_ => { }));
        Assert.True(
            Valid(options => options.MinimumLengthWithSecondFactor = 64)
        );
        Assert.True(
            Valid(options =>
            {
                options.MinimumLength = 8;
                options.MinimumLengthWithSecondFactor = 64;
            })
        );
        Assert.False(
            Valid(options => options.MinimumLengthWithSecondFactor = 7)
        );
        Assert.False(
            Valid(options => options.MinimumLengthWithSecondFactor = 65)
        );
        Assert.True(Valid(options => options.MinimumCharacterClasses = 4));
        Assert.False(Valid(options => options.MinimumCharacterClasses = 5));
        Assert.False(
            Valid(options => options.Enforcement = (PasswordPolicyEnforcement)2)
        );
        Assert.True(
            Valid(options =>
                options.ChangeSessionLifetime = TimeSpan.FromMinutes(1)
            )
        );
        Assert.False(
            Valid(options =>
                options.ChangeSessionLifetime = TimeSpan.FromSeconds(59)
            )
        );
        Assert.False(
            Valid(options =>
                options.ChangeSessionLifetime = TimeSpan
                    .FromDays(1)
                    .Add(TimeSpan.FromTicks(1))
            )
        );

        var identity = new TasselliIdentityOptions();
        Assert.True(identity.IsValid());
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.Passkey;
        Assert.True(identity.IsValid());
        identity.Mfa.AllowedFactors = StrongAuthenticationMethods.None;
        Assert.False(identity.IsValid());
        identity.Mfa.AllowedFactors =
            StrongAuthenticationMethods.Totp
            | StrongAuthenticationMethods.Recovery;
        Assert.False(identity.IsValid());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AReloadOfBoundOptionsReachesTheNextRequest(bool identity)
    {
        IConfigurationRoot configuration = new ConfigurationBuilder()
            .AddInMemoryCollection([])
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
        if (identity)
        {
            services.AddTasselliIdentity(_ => { });
            services
                .AddOptions<TasselliIdentityOptions>()
                .Bind(configuration.GetSection("Identity"));
        }
        else
        {
            services.AddTasselliPasswords();
            services
                .AddOptions<PasswordCredentialOptions>()
                .Bind(configuration.GetSection("Passwords"));
        }
        await using ServiceProvider provider = services.BuildServiceProvider();
        string prefix = identity ? "Identity:Password:" : "Passwords:";
        IdentityPolicyContext context = new("test-product");

        using (IServiceScope first = provider.CreateScope())
        {
            IIdentityPolicyProvider policies =
                first.ServiceProvider.GetRequiredService<IIdentityPolicyProvider>();
            Assert.IsType<OptionsIdentityPolicyProvider>(policies);
            Assert.Equal(
                12,
                (
                    await policies.GetPasswordPolicyAsync(context, default)
                ).MinimumLength
            );
            Assert.False(
                (await policies.GetMfaPolicyAsync(context, default)).Required
            );
        }

        configuration[prefix + "MinimumLength"] = "20";
        configuration[prefix + "MinimumCharacterClasses"] = "2";
        configuration["Identity:Mfa:Required"] = "true";
        configuration.Reload();

        using IServiceScope second = provider.CreateScope();
        IIdentityPolicyProvider reloaded =
            second.ServiceProvider.GetRequiredService<IIdentityPolicyProvider>();
        PasswordPolicy password = await reloaded.GetPasswordPolicyAsync(
            context,
            default
        );
        Assert.Equal(20, password.MinimumLength);
        Assert.Equal(2, password.MinimumCharacterClasses);
        Assert.Equal(
            identity,
            (await reloaded.GetMfaPolicyAsync(context, default)).Required
        );
    }

    [Fact]
    public async Task AHostProviderRegisteredFirstReplacesTheDefault()
    {
        var services = new ServiceCollection();
        var host = new FixedProvider(new(9, 30));
        services.AddScoped<IIdentityPolicyProvider>(_ => host);
        services.AddSingleton<IPasswordHasher>(new Argon2idPasswordHasher());
        services.AddTasselliIdentity(options =>
            options.Mfa.RequiredRoles = ["admin"]
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        Assert.Same(
            host,
            scope.ServiceProvider.GetRequiredService<IIdentityPolicyProvider>()
        );
    }

    [Fact]
    public async Task ASubjectTheSummariesDoNotListHasNoFactors()
    {
        AuthenticationFactorState state =
            await AuthenticationPolicyEvaluator.ReadFactorsAsync(
                new SummaryStore(othersOnly: true),
                new("cloud", TestUserIds.Of("user-1")),
                default
            );

        Assert.Equal(new AuthenticationFactorState(false, 0, false), state);
        Assert.False(state.PasswordChangeRequired);
    }

    [Fact]
    public async Task ThePublicProviderReadsThePasswordOptionsNotTheIdentityOnes()
    {
        using ServiceProvider services = new ServiceCollection()
            .Configure<PasswordCredentialOptions>(options =>
                options.MinimumLength = 14
            )
            .Configure<TasselliIdentityOptions>(options =>
                options.Password.MinimumLength = 10
            )
            .BuildServiceProvider();
        var provider = new OptionsIdentityPolicyProvider(
            services.GetRequiredService<
                IOptionsMonitor<PasswordCredentialOptions>
            >(),
            services.GetRequiredService<
                IOptionsMonitor<TasselliIdentityOptions>
            >()
        );

        PasswordPolicy policy = await provider.GetPasswordPolicyAsync(
            new("test-product"),
            default
        );

        Assert.Equal(14, policy.MinimumLength);
    }

    [Fact]
    public async Task APasswordSettingMadeBeforeTheIdentityIsNeverLostInSilence()
    {
        static ServiceProvider Host(
            Action<PasswordCredentialOptions> earlier,
            Action<PasswordCredentialOptions>? identity = null
        )
        {
            var services = new ServiceCollection();
            services.AddSingleton<IPasswordHasher>(
                new Argon2idPasswordHasher()
            );
            services.AddTasselliPasswords(earlier);
            services.AddTasselliIdentity(options =>
                identity?.Invoke(options.Password)
            );
            return services.BuildServiceProvider();
        }
        static PasswordCredentialOptions Read(ServiceProvider provider) =>
            provider
                .GetRequiredService<
                    IOptionsMonitor<PasswordCredentialOptions>
                >()
                .Get("probe");
        static void Earlier(PasswordCredentialOptions options)
        {
            options.ResetRequiresPassword = true;
            options.MaximumConcurrentVerifications = 3;
            options.LoginNameLimits = [new(TimeSpan.FromHours(1), 7)];
        }

        await using ServiceProvider lost = Host(Earlier);
        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                lost.GetRequiredService<
                    IOptions<PasswordCredentialOptions>
                >().Value
            );
        Assert.Contains("ResetRequiresPassword", error.Message);
        Assert.Contains("MaximumConcurrentVerifications", error.Message);
        Assert.Contains("LoginNameLimits", error.Message);
        Assert.DoesNotContain("MinimumLength", error.Message);
        // Named options are not those of the identity.
        Assert.False(Read(lost).ResetRequiresPassword);

        await using ServiceProvider same = Host(
            options => options.ResetRequiresPassword = true,
            options => options.ResetRequiresPassword = true
        );
        OptionsValidationException other =
            Assert.Throws<OptionsValidationException>(() =>
                same.GetRequiredService<
                    IOptions<PasswordCredentialOptions>
                >().Value
            );
        // Only the stores this host does not register are missing.
        Assert.Contains("IPasswordCredentialStore", other.Message);
    }

    private static async Task EnrollTotpAsync(PasswordFixture f)
    {
        await f.SessionActorAsync();
        f.Authority.Actor = f.Authority.Actor with
        {
            AuthenticatedAt = f.Clock.GetUtcNow(),
        };
        using IServiceScope scope = f.NewScope();
        StrongAuthenticationService authentication =
            scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>();
        TotpEnrollment enrollment =
            await authentication.BeginTotpEnrollmentAsync("Authenticator");
        await authentication.CompleteTotpEnrollmentAsync(
            enrollment.ChallengeId,
            Tasselli.Authentication.Totp.Compute(
                enrollment.SharedSecret,
                f.Clock.GetUtcNow().ToUnixTimeSeconds() / 30
            )
        );
    }

    private sealed class FixedProvider(PasswordPolicy? password)
        : IIdentityPolicyProvider
    {
        public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) =>
            password is null
                ? throw new InvalidOperationException(
                    "The policy store is down."
                )
                : ValueTask.FromResult(password);

        public ValueTask<MfaPolicy> GetMfaPolicyAsync(
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(new MfaPolicy());
    }

    private sealed class RecordingCheck(
        string name,
        bool result,
        List<string> calls
    ) : IPasswordCandidateCheck
    {
        public List<IdentityPolicyContext> Contexts { get; } = [];

        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        )
        {
            calls.Add(name);
            Contexts.Add(context);
            return ValueTask.FromResult(result);
        }
    }

    private sealed class ThrowingCheck : IPasswordCandidateCheck
    {
        public ValueTask<bool> IsAcceptableAsync(
            string candidate,
            IdentityPolicyContext context,
            CancellationToken cancellationToken
        ) => throw new TimeoutException("The breach corpus did not answer.");
    }

    // Reports a TOTP factor for every subject through the summary columns;
    // with othersOnly, only rows of other users that carry every factor.
    private sealed class SummaryStore(bool othersOnly = false)
        : IStrongAuthenticationStore
    {
        public Task<
            IReadOnlyList<AuthenticationFactorSummary>
        > ReadFactorSummariesAsync(
            string authority,
            IReadOnlyCollection<Guid> userIds,
            CancellationToken cancellationToken
        ) =>
            Task.FromResult<IReadOnlyList<AuthenticationFactorSummary>>([
                .. userIds.Select(id => new AuthenticationFactorSummary(
                    othersOnly ? Guid.NewGuid() : id,
                    true,
                    othersOnly ? 2 : 0,
                    othersOnly,
                    0
                )
                {
                    PasswordChangeRequired = othersOnly,
                }),
            ]);

        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }
}
