using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// The attempts a session and its subject have for the TOTP codes of a
// step-up, whatever the challenge and the endpoint that checks them.
public sealed partial class SessionHttpTests
{
    private const string StepUpLimitRule = "tasselli.step-up.limit";

    private const string HostStepUp = "/step-up-limit-test/complete";

    [Fact]
    public async Task WrongStepUpCodesSpendOneBudgetOfTheSessionOnEveryChallenge()
    {
        await using var host = new HttpFixture();
        var limiter = new NamedLimiter();
        var signals = new RecordingSignals();
        await StartStepUpLimitAsync(host, limiter, signals);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();

        await SpendAsync(caller, host, secret, 5);
        Assert.Empty(signals.Written);

        // The code is right, and it is not checked.
        for (int i = 0; i < 2; i++)
        {
            using HttpResponseMessage refused = await CodeAsync(
                caller,
                host.State.Base.Code(secret)
            );
            Assert.Equal(60, refused.Headers.RetryAfter?.Delta?.TotalSeconds);
            Assert.Equal(
                "Authentication.AttemptsExceeded",
                await EnvelopeAsync(refused, HttpStatusCode.TooManyRequests)
            );
        }
        SecuritySignal signal = Assert.Single(signals.Written);
        Assert.Equal(StepUpLimitRule, signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal(
            AuthenticationRules.SubjectKey(host.State.Base.Subject),
            signal.SubjectKey
        );
        Assert.True(SecurityRules.IsValid(signal.Rule));

        // Another session of the subject still steps up, and the sign-in has
        // its own attempts.
        await TotpStepUpAsync(other, host, secret);
        Assert.Equal(
            ["mfa.step-up.session", "mfa.step-up.subject"],
            limiter.Names.Distinct().Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public async Task WrongStepUpCodesOfEverySessionSpendTheBudgetOfTheSubject()
    {
        await using var host = new HttpFixture();
        var signals = new RecordingSignals();
        await StartStepUpLimitAsync(host, new NamedLimiter(), signals);
        Caller first = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller second = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller last = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(first, host);
        host.State.Base.Clock.Advance();
        await SpendAsync(first, host, secret, 5);
        await SpendAsync(second, host, secret, 5);

        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await EnvelopeAsync(
                await CodeAsync(last, host.State.Base.Code(secret)),
                HttpStatusCode.TooManyRequests
            )
        );
        Assert.Single(signals.Written);

        // The window slides, and the right code is checked again.
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(16));
        await last.RefreshAsync();
        await TotpStepUpAsync(last, host, secret);
    }

    [Fact]
    public async Task ARightStepUpCodeGivesItsAttemptBack()
    {
        await using var host = new HttpFixture();
        await StartStepUpLimitAsync(host, new NamedLimiter());
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await SpendAsync(caller, host, secret, 4);
        for (int i = 0; i < 3; i++)
        {
            await TotpStepUpAsync(caller, host, secret);
            host.State.Base.Clock.Advance();
        }
        await SpendAsync(caller, host, secret, 1);
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await EnvelopeAsync(
                await CodeAsync(caller, host.State.Base.Code(secret)),
                HttpStatusCode.TooManyRequests
            )
        );
    }

    [Fact]
    public async Task AFailedReleaseKeepsTheRightStepUpCode()
    {
        await using var host = new HttpFixture();
        await StartStepUpLimitAsync(
            host,
            new NamedLimiter { ReleaseFails = true }
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await TotpStepUpAsync(caller, host, secret);
    }

    [Fact]
    public async Task AChallengeOfAnotherSessionSpendsNoStepUpAttempt()
    {
        await using var host = new HttpFixture();
        var limiter = new NamedLimiter();
        await StartStepUpLimitAsync(host, limiter);
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        Caller other = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        JsonElement challenge = await ValueAsync(
            await other.SendAsync(Identity + "/step-up/totp", new { })
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await EnvelopeAsync(
                await CompleteAsync(
                    caller,
                    Identity + "/step-up/totp/complete",
                    challenge,
                    host.State.Base.Code(secret)
                ),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Empty(limiter.Names);
    }

    // The account change proof, the routes and a host endpoint that resolves
    // the service share the budget, also when the host has its own scope.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EveryEndpointThatChecksAStepUpCodeTakesTheSameBudget(
        bool ownScope
    )
    {
        await using var host = new HttpFixture();
        await StartAccountChangeAsync(
            host,
            new AccountChangePolicies(),
            more: services =>
                services.AddSingleton<IAuthenticationAttemptLimiter>(
                    new NamedLimiter()
                ),
            after: services =>
            {
                if (ownScope)
                {
                    services.AddScoped(_ => new AuthenticationActorScope());
                }
            },
            identity: options =>
            {
                if (!ownScope)
                {
                    options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                }
            },
            map: app =>
                app.MapPost(
                        HostStepUp,
                        async (
                            HttpContext http,
                            StrongAuthenticationService service
                        ) =>
                        {
                            JsonElement input =
                                await http.Request.ReadFromJsonAsync<JsonElement>();
                            try
                            {
                                await service.CompleteVerificationAsync(
                                    input
                                        .GetProperty("challengeId")
                                        .GetString()!,
                                    input.GetProperty("code").GetString()!
                                );
                                return Results.Text("verified");
                            }
                            catch (StrongAuthenticationException error)
                            {
                                return Results.Text(
                                    string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"{error.Code} {error.RetryAfterSeconds}"
                                    )
                                );
                            }
                        }
                    )
                    .RequireAuthorization()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        string? purpose = ownScope ? null : AccountChangePurpose;
        await SpendAsync(caller, host, secret, 5, purpose);

        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await EnvelopeAsync(
                await CodeAsync(caller, host.State.Base.Code(secret), purpose),
                HttpStatusCode.TooManyRequests
            )
        );
        if (ownScope)
        {
            return;
        }
        using HttpResponseMessage direct = await CompleteAsync(
            caller,
            HostStepUp,
            await ValueAsync(
                await caller.SendAsync(Identity + "/step-up/totp", new { })
            ),
            host.State.Base.Code(secret)
        );
        Assert.Equal(
            "Authentication.AttemptsExceeded 60",
            await direct.Content.ReadAsStringAsync()
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WithoutALimiterStepUpCodesHaveNoLimitAndStartSaysSo(
        bool registered
    )
    {
        await using var host = new HttpFixture();
        using var log = new StepUpWarnings();
        await StartIdentityAsync(
            host,
            Admitted(host),
            more: services =>
            {
                services.AddSingleton<ILoggerProvider>(log);
                if (!registered)
                {
                    services.RemoveAll<IAuthenticationAttemptLimiter>();
                }
            },
            configure: options => options.LoginMethods = LoginMethods.Password,
            passwords: false
        );
        if (registered)
        {
            Assert.Empty(log.Messages);
            return;
        }
        string warning = Assert.Single(log.Messages);
        Assert.Contains(
            "IAuthenticationAttemptLimiter",
            warning,
            StringComparison.Ordinal
        );

        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        string secret = await EnrollTotpAsync(caller, host);
        host.State.Base.Clock.Advance();
        await SpendAsync(caller, host, secret, 6);
        await TotpStepUpAsync(caller, host, secret);
    }

    // AddStrongAuthentication alone: no identity, no session id, and a
    // sign-in the host limits itself.
    [Fact]
    public async Task AServiceOfABareContainerLimitsStepUpAndNotTheSignIn()
    {
        await using var state =
            new StrongAuthenticationTests.AuthenticationFixture();
        await state.InitializeAsync();
        TotpEnrollment enrollment = await state.EnrollTotpAsync();
        state.Authority.Actor = state.Authority.Actor with
        {
            SecurityVersion = (
                await state.Store.ReadAsync(state.Subject, default)
            )!.SecurityVersion,
        };
        state.Clock.Advance();
        var limiter = new NamedLimiter();
        var signals = new RecordingSignals();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(state.Clock);
        services.AddSingleton<IStrongAuthenticationStore>(state.Store);
        services.AddSingleton<IStrongAuthenticationAuthority>(state.Authority);
        services.AddSingleton<IAuthenticationAttemptLimiter>(limiter);
        services.AddSingleton<ISecuritySignalWriter>(signals);
        services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test";
            options.Methods = StrongAuthenticationMethods.Totp;
        });
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        string wrong = WrongCode(state.Clock, enrollment.SharedSecret);

        for (int i = 0; i < 6; i++)
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await RefusedAsync(AuthenticationPurpose.Login, wrong)
            );
        }
        Assert.Empty(limiter.Names);
        for (int i = 0; i < 5; i++)
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await RefusedAsync(AuthenticationPurpose.StepUp, wrong)
            );
        }
        for (int i = 0; i < 2; i++)
        {
            Assert.Equal(
                "Authentication.AttemptsExceeded",
                await RefusedAsync(
                    AuthenticationPurpose.StepUp,
                    state.Code(enrollment.SharedSecret)
                )
            );
        }
        // One for both requests, each in its own scope.
        Assert.Single(signals.Written);

        async Task<string> RefusedAsync(
            AuthenticationPurpose purpose,
            string code
        )
        {
            await using AsyncServiceScope scope = provider.CreateAsyncScope();
            StrongAuthenticationService service =
                scope.ServiceProvider.GetRequiredService<StrongAuthenticationService>();
            AuthenticationOptions challenge =
                await service.BeginVerificationAsync(
                    StrongAuthenticationMethods.Totp,
                    purpose
                );
            return (
                await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                    service.CompleteVerificationAsync(
                        challenge.ChallengeId,
                        code,
                        purpose
                    )
                )
            ).Code;
        }
    }

    private static Task StartStepUpLimitAsync(
        HttpFixture host,
        IAuthenticationAttemptLimiter limiter,
        ISecuritySignalWriter? signals = null
    ) => StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.AddSingleton(limiter);
            if (signals is not null)
            {
                services.AddSingleton(signals);
            }
        });

    // Wrong codes, each on a challenge of its own.
    private static async Task SpendAsync(
        Caller caller,
        HttpFixture host,
        string secret,
        int count,
        string? purpose = null
    )
    {
        for (int i = 0; i < count; i++)
        {
            Assert.Equal(
                "Authentication.InvalidProof",
                await EnvelopeAsync(
                    await CodeAsync(
                        caller,
                        WrongCode(host.State.Base.Clock, secret),
                        purpose
                    ),
                    HttpStatusCode.BadRequest
                )
            );
        }
    }

    private static async Task<HttpResponseMessage> CodeAsync(
        Caller caller,
        string code,
        string? purpose = null
    ) =>
        await CompleteAsync(
            caller,
            Identity + "/step-up/totp/complete",
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/step-up/totp",
                    purpose is null ? new { } : new { purpose }
                )
            ),
            code
        );

    private static Task<HttpResponseMessage> CompleteAsync(
        Caller caller,
        string path,
        JsonElement challenge,
        string code
    ) =>
        caller.SendAsync(
            path,
            new
            {
                challengeId = challenge.GetProperty("challengeId").GetString(),
                code,
            }
        );

    private static string WrongCode(TimeProvider clock, string secret)
    {
        long step = clock.GetUtcNow().ToUnixTimeSeconds() / 30;
        string[] near =
        [
            .. Enumerable
                .Range(-2, 5)
                .Select(offset => Totp.Compute(secret, step + offset)),
        ];
        return Enumerable
            .Range(0, 10)
            .Select(digit => new string((char)('0' + digit), 6))
            .First(code => !near.Contains(code));
    }

    // The memory limiter with the key names it was asked for.
    private sealed class NamedLimiter : IAuthenticationAttemptLimiter
    {
        private readonly MemoryLimiter _inner = new();

        public ConcurrentQueue<string> Names { get; } = new();

        public bool ReleaseFails { get; init; }

        public Task<Result> TryAcquireAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset now,
            CancellationToken cancellationToken
        )
        {
            foreach (ActionLimitKey key in keys)
            {
                Names.Enqueue(key.Name);
            }
            return _inner.TryAcquireAsync(keys, now, cancellationToken);
        }

        public Task ReleaseAsync(
            IReadOnlyList<ActionLimitKey> keys,
            DateTimeOffset acquiredAt,
            CancellationToken cancellationToken
        ) =>
            ReleaseFails
                ? throw new InvalidOperationException("no release")
                : _inner.ReleaseAsync(keys, acquiredAt, cancellationToken);
    }

    // The warnings about step-up attempts, whatever their category.
    private sealed class StepUpWarnings : ILoggerProvider, ILogger
    {
        public ConcurrentQueue<string> Messages { get; } = new();

        public ILogger CreateLogger(string categoryName) => this;

        public void Dispose() { }

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            string message = formatter(state, exception);
            if (
                logLevel == LogLevel.Warning
                && message.Contains("step-up", StringComparison.Ordinal)
            )
            {
                Messages.Enqueue(message);
            }
        }
    }
}
