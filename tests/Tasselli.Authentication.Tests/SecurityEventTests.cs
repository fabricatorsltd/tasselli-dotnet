using System.Collections.Immutable;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

// 11.2: events after commit, failures never reach the operation. The counter
// is process wide, so every test that throws from an observer lives here.
public sealed class SecurityEventTests
{
    private const string Reset = "a brand new passphrase";

    [Fact]
    public async Task APasswordSetIsReportedOnceAfterTheWrite()
    {
        var sink = new SecurityEventSink();
        await using var f = new PasswordFixture(more: Observe(sink));
        await f.InitializeAsync();
        PasswordCredential? atEvent = null;
        sink.Probe = async _ =>
            atEvent = await f.PasswordStore.ReadAsync(f.Subject, default);

        await f.SeedAsync();

        SecurityEvent set = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordSet, set.Kind);
        Assert.Equal(f.Subject, set.Subject);
        Assert.Equal("test:seed", set.ActorKey);
        Assert.Equal(f.Clock.GetUtcNow(), set.OccurredAt);
        Assert.NotNull(atEvent);
    }

    [Fact]
    public async Task ASelfServiceChangeIsReportedWithoutAnActorKey()
    {
        var sink = new SecurityEventSink();
        await using var f = new PasswordFixture(more: Observe(sink));
        await f.InitializeAsync();
        await f.SeedAsync();
        await f.SessionActorAsync();
        sink.Events.Clear();

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ChangePasswordAsync(
                "not the password",
                Reset,
                PasswordFixture.Network,
                Guid.NewGuid()
            )
        );
        Assert.Empty(sink.Events);
        await f.Passwords.ChangePasswordAsync(
            PasswordFixture.Password,
            Reset,
            PasswordFixture.Network,
            Guid.NewGuid()
        );

        SecurityEvent changed = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordChanged, changed.Kind);
        Assert.Equal(f.Subject, changed.Subject);
        Assert.Null(changed.ActorKey);
    }

    [Fact]
    public async Task OnlyAReplaceImportThatChangesTheHashIsReported()
    {
        var sink = new SecurityEventSink();
        await using var f = new PasswordFixture(more: Observe(sink));
        await f.InitializeAsync();
        string first = f.Hasher.Hash("an imported passphrase");

        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(f.Subject, first, "lab:import")
        );
        Assert.Equal(
            PasswordImportStatus.Skipped,
            await f.Passwords.ImportAsync(
                f.Subject,
                f.Hasher.Hash("another one"),
                "lab:import"
            )
        );
        Assert.Equal(
            PasswordImportStatus.Unchanged,
            await f.Passwords.ImportAsync(
                f.Subject,
                first,
                "lab:import",
                PasswordImportMode.Replace
            )
        );
        Assert.Empty(sink.Events);
        Assert.Equal(
            PasswordImportStatus.Imported,
            await f.Passwords.ImportAsync(
                f.Subject,
                f.Hasher.Hash("a replacement"),
                "lab:replace",
                PasswordImportMode.Replace
            )
        );

        SecurityEvent replaced = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordImportedReplace, replaced.Kind);
        Assert.Equal("lab:replace", replaced.ActorKey);
    }

    [Fact]
    public async Task AWriteThatReturnsConflictReportsNothing()
    {
        var sink = new SecurityEventSink();
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<ISecurityEventObserver>(sink);
            services.Replace(
                ServiceDescriptor.Scoped<IPasswordCredentialStore>(
                    _ => new ConflictStore()
                )
            );
        });
        await f.InitializeAsync();

        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.SetPasswordAsync(
                f.Subject,
                PasswordFixture.Password,
                "test:set"
            )
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Passwords.ImportAsync(
                f.Subject,
                f.Hasher.Hash("a replacement"),
                "lab:replace",
                PasswordImportMode.Replace
            )
        );

        Assert.Empty(sink.Events);
    }

    [Fact]
    public async Task AStaffIssueIsReportedAfterTheMailAndASelfServiceRequestIsNot()
    {
        var sink = new SecurityEventSink();
        await using var r = new ResetFixture(more: Observe(sink));
        await r.InitializeAsync();
        await r.F.SeedAsync();
        sink.Events.Clear();
        int mailedAtEvent = -1;
        sink.Probe = _ =>
        {
            mailedAtEvent = r.Mailer.Links.Count;
            return Task.CompletedTask;
        };

        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        Assert.Empty(sink.Events);
        Assert.Single(r.Mailer.Links);
        r.Mailer.Links.Clear();
        r.Mailer.Failure = new InvalidOperationException("mail is down");
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42")
        );
        Assert.Empty(sink.Events);
        r.Mailer.Failure = null;
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");

        SecurityEvent issued = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordResetIssued, issued.Kind);
        Assert.Equal(r.F.Subject, issued.Subject);
        Assert.Equal("staff:42", issued.ActorKey);
        Assert.Equal(1, mailedAtEvent);
    }

    [Fact]
    public async Task AResetCompletionIsReportedWithItsIssuerAndNeverForABadToken()
    {
        var sink = new SecurityEventSink();
        await using var r = new ResetFixture(more: Observe(sink));
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.IssueForSubjectAsync(r.F.Subject, "staff:42");
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        PasswordResetLink[] links = [.. r.Mailer.Links];
        sink.Events.Clear();
        PasswordCredential? atEvent = null;
        sink.Probe = async _ =>
            atEvent = await r.F.PasswordStore.ReadAsync(r.F.Subject, default);

        Assert.Equal(
            PasswordResetStatus.Invalid,
            await r.Reset.CompleteAsync("x".PadRight(66, 'x'), Reset)
        );
        Assert.Empty(sink.Events);
        Assert.Equal(
            PasswordResetStatus.Completed,
            await r.Reset.CompleteAsync(links[0].Token, Reset)
        );

        SecurityEvent completed = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordReset, completed.Kind);
        Assert.Equal(r.F.Subject, completed.Subject);
        Assert.Equal("staff:42", completed.ActorKey);
        Assert.NotNull(atEvent);
        Assert.Equal(
            PasswordVerification.Success,
            r.F.Hasher.Verify(Reset, atEvent.Hash)
        );
        Assert.DoesNotContain(
            links[0].Token,
            JsonSerializer.Serialize(completed)
        );
        Assert.DoesNotContain(Reset, JsonSerializer.Serialize(completed));
    }

    [Fact]
    public async Task ASelfServiceCompletionIsReportedUnderTheTasselliActor()
    {
        var sink = new SecurityEventSink();
        await using var r = new ResetFixture(more: Observe(sink));
        await r.InitializeAsync();
        await r.F.SeedAsync();
        await r.Reset.RequestAsync(
            "alice@example.com",
            PasswordFixture.Network
        );
        sink.Events.Clear();

        await r.Reset.CompleteAsync(r.Mailer.Links.Single().Token, Reset);

        SecurityEvent completed = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.PasswordReset, completed.Kind);
        Assert.Equal("foundation.password-reset", completed.ActorKey);
    }

    [Fact]
    public async Task FactorWritesAreReportedOnceAfterCommitAndNeverOnFailure()
    {
        var sink = new SecurityEventSink();
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        StrongAuthenticationService service = Service(f, sink);
        int factorsAtEvent = -1;
        sink.Probe = async _ =>
            factorsAtEvent = (await service.ListFactorsAsync()).Length;

        TotpEnrollment totp = await service.BeginTotpEnrollmentAsync(
            "Authenticator"
        );
        Assert.Empty(sink.Events);
        await service.CompleteTotpEnrollmentAsync(
            totp.ChallengeId,
            f.Code(totp.SharedSecret)
        );
        SecurityEvent enrolled = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.FactorEnrolled, enrolled.Kind);
        Assert.Equal(StrongAuthenticationMethods.Totp, enrolled.Method);
        Assert.Equal(f.Subject, enrolled.Subject);
        Assert.Equal(1, factorsAtEvent);

        await f.ElevateAsync(totp.SharedSecret);
        string[] codes = [.. await service.RegenerateRecoveryCodesAsync()];
        SecurityEvent regenerated = sink.Events[^1];
        Assert.Equal(2, sink.Events.Count);
        Assert.Equal(
            SecurityEventKind.RecoveryCodesRegenerated,
            regenerated.Kind
        );
        Assert.Equal(StrongAuthenticationMethods.Recovery, regenerated.Method);

        string id = (await service.ListFactorsAsync()).Single().Id;
        f.Authority.Policy = f.Authority.Policy with
        {
            RequireEnrolledFactor = false,
            SessionEffect = FactorChangeSessionEffect.Preserve,
        };
        f.Failure.Enabled = true;
        await Assert.ThrowsAnyAsync<Exception>(() =>
            service.RemoveFactorAsync(id)
        );
        f.Failure.Enabled = false;
        Assert.Equal(2, sink.Events.Count);
        await service.RemoveFactorAsync(id);
        SecurityEvent removed = sink.Events[^1];
        Assert.Equal(3, sink.Events.Count);
        Assert.Equal(SecurityEventKind.FactorRemoved, removed.Kind);
        Assert.Equal(StrongAuthenticationMethods.Totp, removed.Method);
        Assert.Equal(0, factorsAtEvent);

        string serialized = JsonSerializer.Serialize(sink.Events);
        Assert.DoesNotContain(totp.SharedSecret, serialized);
        Assert.All(codes, code => Assert.DoesNotContain(code, serialized));
    }

    [Fact]
    public async Task AFactorResetIsReportedOncePerEventId()
    {
        var sink = new SecurityEventSink();
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        StrongAuthenticationService service = Service(f, sink);
        await f.EnrollTotpAsync();
        var id = Guid.NewGuid();

        Assert.True(
            await service.ResetFactorsAsync(
                f.Subject,
                id,
                FactorResetScope.All,
                "staff:1"
            )
        );
        Assert.False(
            await service.ResetFactorsAsync(
                f.Subject,
                id,
                FactorResetScope.All,
                "staff:1"
            )
        );

        SecurityEvent reset = Assert.Single(sink.Events);
        Assert.Equal(SecurityEventKind.FactorsReset, reset.Kind);
        Assert.Equal(f.Subject, reset.Subject);
        Assert.Equal("staff:1", reset.ActorKey);
    }

    [Fact]
    public async Task AThrowingObserverIsCountedAndTheWriteAndTheNextObserverStand()
    {
        long failures = 0;
        // The counter belongs to the process and other tests run beside this one.
        var own = new AsyncLocal<bool> { Value = true };
        using System.Diagnostics.Metrics.MeterListener listener =
            PostLoginHookTests.Listen(
                "tasselli.security_events.failures",
                value =>
                {
                    if (own.Value)
                    {
                        Interlocked.Add(ref failures, value);
                    }
                }
            );
        var after = new SecurityEventSink();
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<ISecurityEventObserver>(
                new SecurityEventSink { Failure = new() }
            );
            services.AddSingleton<ISecurityEventObserver>(
                new SecurityEventSink { Cancelled = true }
            );
            services.AddSingleton<ISecurityEventObserver>(after);
        });
        await f.InitializeAsync();

        await f.SeedAsync();

        Assert.Equal(2, Interlocked.Read(ref failures));
        Assert.Single(after.Events);
        Assert.Equal(1, await f.AuditCountAsync("Authentication.PasswordSet"));
        Assert.Equal(
            PasswordLoginStatus.Succeeded,
            (await f.LoginAsync()).Status
        );
    }

    [Fact]
    public async Task ObserversRunInRegistrationOrder()
    {
        List<string> order = [];
        var first = new SecurityEventSink { Name = "first", Order = order };
        var second = new SecurityEventSink { Name = "second", Order = order };
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddSingleton<ISecurityEventObserver>(first);
            services.AddSingleton<ISecurityEventObserver>(second);
        });
        await f.InitializeAsync();

        await f.SeedAsync();

        Assert.Equal(["first", "second"], order);
    }

    [Fact]
    public void AnEventCarriesNoSecretFields()
    {
        Assert.Equal(
            [
                "Actor",
                "ActorKey",
                "Kind",
                "Method",
                "OccurredAt",
                "ProviderId",
                "RecoveryReplacement",
                "Subject",
            ],
            typeof(SecurityEvent)
                .GetProperties()
                .Select(property => property.Name)
                .Where(name => name != "EqualityContract")
                .Order()
        );
    }

    [Fact]
    public void BothZeroTwentyFiveConstructorsStillBindAndTheOverloadIsExact()
    {
        Type[] primary =
        [
            typeof(IStrongAuthenticationStore),
            typeof(IStrongAuthenticationAuthority),
            typeof(IOptions<StrongAuthenticationOptions>),
            typeof(TimeProvider),
        ];
        Assert.NotNull(
            typeof(StrongAuthenticationService).GetConstructor([
                .. primary,
                typeof(IPasskeyVerifier),
            ])
        );
        Assert.NotNull(
            typeof(StrongAuthenticationService).GetConstructor([
                .. primary,
                typeof(AuthenticationActorScope),
                typeof(IPasskeyVerifier),
            ])
        );
        Assert.NotNull(
            typeof(StrongAuthenticationService).GetConstructor([
                .. primary,
                typeof(AuthenticationActorScope),
                typeof(IEnumerable<ISecurityEventObserver>),
                typeof(IPasskeyVerifier),
            ])
        );
    }

    [Fact]
    public async Task DependencyInjectionWithValidateOnBuildResolvesTheObserverOverload()
    {
        var sink = new SecurityEventSink();
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        var services = new ServiceCollection();
        services.AddSingleton<TimeProvider>(f.Clock);
        services.AddSingleton<IStrongAuthenticationStore>(f.Store);
        services.AddSingleton<IStrongAuthenticationAuthority>(f.Authority);
        services.AddStrongAuthentication(options =>
        {
            options.Authority = "cloud";
            options.Issuer = "Test product";
            options.Methods =
                StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Recovery;
        });
        services.AddSingleton<ISecurityEventObserver>(sink);
        await using ServiceProvider provider = services.BuildServiceProvider(
            new ServiceProviderOptions
            {
                ValidateOnBuild = true,
                ValidateScopes = true,
            }
        );
        using IServiceScope scope = provider.CreateScope();

        await f.EnrollTotpAsync();
        await scope
            .ServiceProvider.GetRequiredService<StrongAuthenticationService>()
            .ResetFactorsAsync(
                f.Subject,
                Guid.NewGuid(),
                FactorResetScope.All,
                "staff:2"
            );
        Assert.Equal("staff:2", Assert.Single(sink.Events).ActorKey);
    }

    private static Action<IServiceCollection> Observe(
        ISecurityEventObserver observer
    ) => services => services.AddSingleton(observer);

    private static StrongAuthenticationService Service(
        StrongAuthenticationTests.AuthenticationFixture f,
        ISecurityEventObserver observer
    ) =>
        new(
            f.Store,
            f.Authority,
            Options.Create(
                new StrongAuthenticationOptions
                {
                    Authority = "cloud",
                    Issuer = "Test product",
                    Methods =
                        StrongAuthenticationMethods.Totp
                        | StrongAuthenticationMethods.Recovery,
                }
            ),
            f.Clock,
            new AuthenticationActorScope(),
            [observer]
        );

    // Every write fails to commit.
    private sealed class ConflictStore : IPasswordCredentialStore
    {
        public Task<PasswordCredential?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => Task.FromResult<PasswordCredential?>(null);

        public Task<PasswordWriteStatus> WriteAsync(
            PasswordWrite write,
            CancellationToken cancellationToken
        ) => Task.FromResult(PasswordWriteStatus.Conflict);

        public Task RecordRejectionAsync(
            string authority,
            AuthenticationSubject? subject,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.CompletedTask;
    }
}

internal sealed class SecurityEventSink : ISecurityEventObserver
{
    public List<SecurityEvent> Events { get; } = [];

    public Func<SecurityEvent, Task>? Probe { get; set; }

    public Exception? Failure { get; init; }

    public bool Cancelled { get; init; }

    public string? Name { get; init; }

    public List<string>? Order { get; init; }

    public List<SecurityEvent> Of(SecurityEventKind kind) =>
        [.. Events.Where(value => value.Kind == kind)];

    public async Task OnEventAsync(
        SecurityEvent securityEvent,
        CancellationToken cancellationToken
    )
    {
        if (Failure is not null)
        {
            throw Failure;
        }
        if (Cancelled)
        {
            throw new OperationCanceledException();
        }
        Events.Add(securityEvent);
        Order?.Add(Name!);
        if (Probe is { } probe)
        {
            await probe(securityEvent);
        }
    }
}
