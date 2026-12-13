using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// The start route's own checks, the authentication an impersonation copies
// and the identity routes' map-time and post-enrollment guards.
public sealed partial class SessionHttpTests
{
    [Fact]
    public async Task ImpersonationRoutesNeedTheIdentityRegistration()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.Configure<TasselliIdentityOptions>(options =>
            options.Impersonation.Enabled = true
        );
        builder.Services.AddSingleton<IImpersonationAuthorizer>(
            new Authorizer()
        );
        await using WebApplication app = builder.Build();

        Assert.Equal(
            "Call AddTasselliIdentity before MapTasselliImpersonation.",
            Assert
                .Throws<InvalidOperationException>(() =>
                    app.MapTasselliImpersonation()
                )
                .Message
        );
    }

    [Fact]
    public async Task ANestedStartIsRefusedBeforeItsInputOrTheAuthorizer()
    {
        await using var host = new HttpFixture();
        var authorizer = new Authorizer();
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller caller = await ImpersonatingAsync(
            host,
            SessionProfile.Native,
            device
        );

        // The reason code is malformed too: the nested refusal comes first.
        Assert.Equal(
            (HttpStatusCode.Conflict, ImpersonationActions.Nested),
            await RefusalAsync(
                await caller.SendAsync(
                    Impersonation + "native",
                    new
                    {
                        userId = TestUserIds.Text("user-1"),
                        reasonCode = "",
                        requestId = InteractiveSessionService.NewRequestId(),
                    }
                )
            )
        );
        Assert.Single(authorizer.Requests);
    }

    [Fact]
    public async Task ASelfStartOrAMalformedReasonNeverReachesTheAuthorizer()
    {
        await using var host = new HttpFixture();
        // The authorizer denies, so a start that reached it answers 403.
        var authorizer = new Authorizer { Lifetime = null };
        await StartImpersonationAsync(host, authorizer);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host);
        Caller staff = await Caller.PasskeyLoginAsync(
            host,
            SessionProfile.Native,
            device
        );

        foreach (
            object start in new object[]
            {
                Start("user-1"),
                new
                {
                    userId = TestUserIds.Text("user-2"),
                    reasonCode = "support ticket",
                    requestId = InteractiveSessionService.NewRequestId(),
                },
            }
        )
        {
            Assert.Equal(
                "Authentication.InvalidInput",
                await EnvelopeAsync(
                    await staff.SendAsync(Impersonation + "native", start),
                    HttpStatusCode.BadRequest
                )
            );
        }
        Assert.Empty(authorizer.Requests);
    }

    // A Primary staff session that sends a passkey step-up proof with the
    // start: the impersonation carries the proof's assurance and time.
    [Fact]
    public async Task AStartWithAStepUpProofCopiesTheProof()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(host, new Authorizer());
        Caller staff = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, staff);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        string proof = await PasskeyStepUpAsync(staff, device);

        JsonElement session = (
            await ValueAsync(
                await staff.SendAsync(
                    Impersonation + "native",
                    Start("user-2"),
                    (StepUpHeader, proof)
                )
            )
        ).GetProperty("session");

        Assert.Equal(
            (int)AuthenticationAssurance.PhishingResistant,
            session.GetProperty("assurance").GetInt32()
        );
        Assert.Equal(
            host.State.Base.Clock.GetUtcNow(),
            session.GetProperty("authenticatedAt").GetDateTimeOffset()
        );
    }

    // A Primary staff session elevated by a passkey proof starts with no
    // header: the impersonation carries the elevation's assurance and time.
    [Fact]
    public async Task AStartInsideAStrongerElevationCopiesTheElevation()
    {
        await using var host = new HttpFixture();
        await StartImpersonationAsync(
            host,
            new Authorizer(),
            configure: options =>
                options.ElevationLifetime = TimeSpan.FromMinutes(5)
        );
        Caller staff = await Caller.LoginAsync(host, SessionProfile.Native);
        using PasskeyTests.SoftwareAuthenticator device =
            await StaffDeviceAsync(host, staff);
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));
        DateTimeOffset elevatedAt = host.State.Base.Clock.GetUtcNow();
        await ElevateAsync(staff, await PasskeyStepUpAsync(staff, device));
        host.State.Base.Clock.Advance(TimeSpan.FromMinutes(1));

        JsonElement session = (
            await ValueAsync(
                await staff.SendAsync(Impersonation + "native", Start("user-2"))
            )
        ).GetProperty("session");

        Assert.Equal(
            (int)AuthenticationAssurance.PhishingResistant,
            session.GetProperty("assurance").GetInt32()
        );
        Assert.Equal(
            elevatedAt,
            session.GetProperty("authenticatedAt").GetDateTimeOffset()
        );
    }

    [Fact]
    public async Task PasskeyLoginWithoutAnAttemptLimiterFailsAtMapTime()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(
                    host,
                    Admitted(host),
                    passwords: false,
                    after: services =>
                        services.RemoveAll<IAuthenticationAttemptLimiter>()
                )
            );
        Assert.Equal(
            "Tasselli passkey login needs an IAuthenticationAttemptLimiter, for example AddTasselliPasswordStore.",
            error.Message
        );
    }

    [Fact]
    public async Task APasskeyMethodWithoutAVerifierFailsAtMapTime()
    {
        await using var host = new HttpFixture();
        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                StartIdentityAsync(host, Admitted(host), after: services =>
                    services.RemoveAll<IPasskeyVerifier>()
                )
            );
        Assert.Equal(
            "StrongAuthenticationOptions.Methods lists Passkey, but no IPasskeyVerifier is registered: call AddNativePasskeys, register a verifier, or remove Passkey from Methods.",
            error.Message
        );
    }

    [Fact]
    public async Task FactorRenamesAreLimitedPerSubject()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<IAuthenticationFactsSource>(
                    new IdentityFactsSource()
                );
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Totp
                );
                services.AddSingleton<IPasswordHasher>(new PlainHasher());
                services.AddSingleton<IAuthenticationAttemptLimiter>(
                    new MemoryLimiter()
                );
                services.AddSingleton<IPasswordCredentialStore>(
                    new MemoryPasswords()
                );
                services.AddTasselliIdentity(options =>
                    options.FactorRenameLimit = new(TimeSpan.FromHours(1), 2)
                );
            },
            map: app => app.MapTasselliIdentity()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );
        await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = Tasselli.Authentication.Totp.Compute(
                        totp.GetProperty("sharedSecret").GetString()!,
                        host.State.Base.Clock.GetUtcNow().ToUnixTimeSeconds()
                            / 30
                    ),
                }
            )
        );
        string path =
            Identity
            + "/factors/"
            + (await ValueAsync(await caller.SendAsync(Identity + "/factors")))
                .EnumerateArray()
                .Single()
                .GetProperty("id")
                .GetString();

        foreach (string name in new[] { "Tablet", "Phone" })
        {
            using HttpResponseMessage renamed = await caller.PatchAsync(
                path,
                new { name }
            );
            Assert.Equal(HttpStatusCode.NoContent, renamed.StatusCode);
        }
        using HttpResponseMessage limited = await caller.PatchAsync(
            path,
            new { name = "Watch" }
        );

        Assert.NotNull(limited.Headers.RetryAfter);
        Assert.Equal(
            "Authentication.AttemptsExceeded",
            await EnvelopeAsync(limited, HttpStatusCode.TooManyRequests)
        );
        Assert.Equal(
            "Phone",
            (await ValueAsync(await caller.SendAsync(Identity + "/factors")))
                .EnumerateArray()
                .Single()
                .GetProperty("name")
                .GetString()
        );
    }

    // With the host's own authority and principal source, the identity
    // facts are first read after the enrollment: a subject they do not admit
    // is not told to sign in again for MFA.
    [Fact]
    public async Task AnEnrollmentTheIdentityFactsDoNotAdmitAsksForNoNewSignIn()
    {
        await using var host = new HttpFixture();
        await host.StartAsync(
            services: services =>
            {
                services.AddSingleton<IAuthenticationFactsSource>(
                    new IdentityFactsSource()
                );
                services.Configure<StrongAuthenticationOptions>(options =>
                    options.Methods |= StrongAuthenticationMethods.Totp
                );
                services.AddSingleton<IPasswordHasher>(new PlainHasher());
                services.AddSingleton<IAuthenticationAttemptLimiter>(
                    new MemoryLimiter()
                );
                services.AddSingleton<IPasswordCredentialStore>(
                    new MemoryPasswords()
                );
                services.AddTasselliIdentity(_ => { });
            },
            map: app => app.MapTasselliIdentity()
        );
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );

        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                }
            )
        );

        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());

        // Renamed over HTTP by the same session, without a proof.
        JsonElement listed = (
            await ValueAsync(await caller.SendAsync(Identity + "/factors"))
        )
            .EnumerateArray()
            .Single();
        Assert.Equal(
            JsonValueKind.Null,
            listed.GetProperty("lastUsedAt").ValueKind
        );
        string path = Identity + "/factors/" + listed.GetProperty("id");
        using HttpResponseMessage renamed = await caller.PatchAsync(
            path,
            new { name = "Tablet" }
        );
        Assert.Equal(HttpStatusCode.NoContent, renamed.StatusCode);
        Assert.Equal(
            "Authentication.InvalidInput",
            await EnvelopeAsync(
                await caller.PatchAsync(path, new { name = "" }),
                HttpStatusCode.BadRequest
            )
        );
        Assert.Equal(
            "Tablet",
            (await ValueAsync(await caller.SendAsync(Identity + "/factors")))
                .EnumerateArray()
                .Single()
                .GetProperty("name")
                .GetString()
        );
    }

    // The enrollment is committed before the raise: a raise that fails
    // answers the enrollment without new credentials and logs a warning.
    [Fact]
    public async Task ARaiseThatFailsAfterTheEnrollmentAnswersTheEnrollment()
    {
        await using var host = new HttpFixture();
        using var logs = new WarningLog();
        var passwords = new MemoryPasswords();
        passwords.Set(host.State.Base.Subject, StoredPassword);
        await StartIdentityAsync(host, Admitted(host), more: services =>
        {
            services.AddSingleton<IPasswordCredentialStore>(passwords);
            services.AddSingleton<ILoggerProvider>(logs);
            services.AddSingleton(_ =>
                RaiseFailingStore.Create(host.State.Base.Store)
            );
        });
        Caller caller = await Caller.LoginAsync(host, SessionProfile.Native);
        JsonElement totp = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment",
                new { name = "Phone" }
            )
        );

        JsonElement enrolled = await ValueAsync(
            await caller.SendAsync(
                Identity + "/factors/totp/enrollment/complete",
                new
                {
                    challengeId = totp.GetProperty("challengeId").GetString(),
                    code = host.State.Base.Code(
                        totp.GetProperty("sharedSecret").GetString()!
                    ),
                },
                (StepUpHeader, await PasswordProofAsync(caller))
            )
        );

        Assert.False(enrolled.GetProperty("signInAgainForMfa").GetBoolean());
        Assert.False(enrolled.TryGetProperty("session", out _));
        Assert.Contains(logs.Messages, message =>
            message.StartsWith(
                "Raising the assurance of session",
                StringComparison.Ordinal
            )
        );
        await OkAsync(caller);
    }

    private static async Task<string> PasskeyStepUpAsync(
        Caller caller,
        PasskeyTests.SoftwareAuthenticator device
    )
    {
        JsonElement options = await ValueAsync(
            await caller.SendAsync(Identity + "/step-up/passkey", new { })
        );
        using var assertion = JsonDocument.Parse(
            device.Assert(options.GetProperty("publicKey").GetRawText())
        );
        return (
            await ValueAsync(
                await caller.SendAsync(
                    Identity + "/step-up/passkey/complete",
                    new
                    {
                        challengeId = options
                            .GetProperty("challengeId")
                            .GetString(),
                        credential = assertion.RootElement.Clone(),
                    }
                )
            )
        )
            .GetProperty("proof")
            .GetString()!;
    }

    private static async Task ElevateAsync(Caller caller, string proof)
    {
        using HttpResponseMessage elevated = await caller.SendAsync(
            "/auth/session/" + caller.Path + "/elevate",
            new { proof }
        );
        elevated.EnsureSuccessStatusCode();
    }

    // Forwards every call to the store and fails the assurance raise.
    // Not sealed: DispatchProxy derives from it.
    public class RaiseFailingStore : DispatchProxy
    {
        private IInteractiveSessionStore _inner = null!;

        public static IInteractiveSessionStore Create(
            IInteractiveSessionStore inner
        )
        {
            IInteractiveSessionStore proxy = Create<
                IInteractiveSessionStore,
                RaiseFailingStore
            >();
            ((RaiseFailingStore)(object)proxy)._inner = inner;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? method, object?[]? args)
        {
            if (
                method?.Name
                == nameof(IInteractiveSessionStore.RaiseSessionAssuranceAsync)
            )
            {
                return Task.FromException<SessionGrant?>(
                    new InvalidOperationException("The session store is down.")
                );
            }
            try
            {
                return method!.Invoke(_inner, args);
            }
            catch (TargetInvocationException error)
                when (error.InnerException is not null)
            {
                throw error.InnerException;
            }
        }
    }

    // Records the messages of the warnings logged.
    private sealed class WarningLog : ILoggerProvider, ILogger
    {
        private readonly List<string> _messages = [];

        public IReadOnlyList<string> Messages
        {
            get
            {
                lock (_messages)
                {
                    return [.. _messages];
                }
            }
        }

        public ILogger CreateLogger(string categoryName) => this;

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) =>
            logLevel >= LogLevel.Warning;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter
        )
        {
            if (logLevel < LogLevel.Warning)
            {
                return;
            }
            lock (_messages)
            {
                _messages.Add(formatter(state, exception));
            }
        }

        public void Dispose() { }
    }
}
