using System.Text.Json;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;

namespace Tasselli.Integrations.Tests;

public sealed class AssuranceRequirementTests
{
    private const string Binding = "session-binding";

    [Theory]
    [InlineData(AuthenticationAssurance.None, 60)]
    [InlineData(AuthenticationAssurance.Recovery, 60)]
    [InlineData(AuthenticationAssurance.Primary, 9)]
    [InlineData(AuthenticationAssurance.Primary, 86401)]
    public void RequirementRejectsLevelsOutsideTheChainAndAgesOutOfRange(
        AuthenticationAssurance level,
        int seconds
    ) =>
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            new AssuranceRequirement(level, TimeSpan.FromSeconds(seconds))
        );

    [Fact]
    public void AnUndefinedRequiredLevelIsNeverMet()
    {
        foreach (
            AuthenticationAssurance actual in Enum.GetValues<AuthenticationAssurance>()
        )
        {
            Assert.False(
                AuthenticationRules.Meets(actual, (AuthenticationAssurance)99)
            );
        }
    }

    [Fact]
    public async Task RequirementTightensThePolicyAndNeverRelaxesIt()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, _) = Service(f);
        // The step-up policy is Primary within 10 minutes.
        f.Authority.Actor = await ActorAsync(
            f,
            f.Clock.GetUtcNow().AddMinutes(-2),
            AuthenticationAssurance.Primary
        );

        await service.RequireCurrentAssuranceAsync(
            new(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(5)),
            false
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(1)
                    ),
                    false
                )
            )
        );
        Assert.Equal(
            "Authentication.StepUpRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    new(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(5)
                    ),
                    false
                )
            )
        );

        f.Authority.Actor = f.Authority.Actor with
        {
            AuthenticatedAt = f.Clock.GetUtcNow().AddMinutes(-15),
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    new(AuthenticationAssurance.Primary, TimeSpan.FromHours(1)),
                    false
                )
            )
        );
    }

    [Fact]
    public async Task ElevationIsHeldToTheRequirementToo()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, _) = Service(f);
        AuthenticationAccount account = await f.AccountAsync();
        DateTimeOffset now = f.Clock.GetUtcNow();
        f.Authority.Actor = await ActorAsync(
            f,
            now.AddHours(-1),
            AuthenticationAssurance.Primary
        ) with
        {
            Elevation = new(
                StrongAuthenticationMethods.Primary,
                AuthenticationAssurance.Primary,
                now.AddMinutes(-2),
                now.AddMinutes(3),
                account.SecurityVersion,
                account.SessionVersion,
                account.CredentialVersion
            ),
        };

        await service.RequireCurrentAssuranceAsync(
            new(AuthenticationAssurance.Primary, TimeSpan.FromMinutes(5)),
            true
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    new(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromMinutes(1)
                    ),
                    true
                )
            )
        );
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(
                    new(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(5)
                    ),
                    true
                )
            )
        );
    }

    [Fact]
    public async Task RedeemWithAMinimumLeavesAnInsufficientOrOldProofUnconsumed()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, AuthenticationActorScope scope) =
            Service(f);
        string token = await StepUpProofAsync(f, service, scope);
        f.Authority.Actor = await ActorAsync(
            f,
            f.Clock.GetUtcNow().AddHours(-1),
            AuthenticationAssurance.Primary
        );

        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                service.RedeemAsync(
                    token,
                    f.Subject,
                    AuthenticationPurpose.StepUp,
                    new AssuranceRequirement(
                        AuthenticationAssurance.MultiFactor,
                        TimeSpan.FromMinutes(5)
                    )
                )
            )
        );
        f.Clock.Advance(TimeSpan.FromSeconds(20));
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                service.RedeemAsync(
                    token,
                    f.Subject,
                    AuthenticationPurpose.StepUp,
                    new AssuranceRequirement(
                        AuthenticationAssurance.Primary,
                        TimeSpan.FromSeconds(10)
                    )
                )
            )
        );

        VerifiedAuthentication verified = await service.RedeemAsync(
            token,
            f.Subject,
            AuthenticationPurpose.StepUp,
            new AssuranceRequirement(
                AuthenticationAssurance.Primary,
                TimeSpan.FromMinutes(1)
            )
        );
        Assert.Equal(AuthenticationAssurance.Primary, verified.Assurance);
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                service.RedeemAsync(
                    token,
                    f.Subject,
                    AuthenticationPurpose.StepUp
                )
            )
        );
    }

    [Fact]
    public async Task WrapperRedemptionSpendsAProofBelowTheSessionAndGivesNothing()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, AuthenticationActorScope scope) =
            Service(f);
        string token = await StepUpProofAsync(f, service, scope);
        f.Authority.Actor = await ActorAsync(
            f,
            f.Clock.GetUtcNow().AddHours(-1),
            AuthenticationAssurance.MultiFactor
        );

        // A Primary proof cannot raise a MultiFactor session: it is spent
        // and gives nothing, so the request goes on without a proof.
        Assert.Null(
            await service.RedeemStepUpAsync(
                token,
                f.Subject,
                null,
                AuthenticationAssurance.MultiFactor,
                default
            )
        );
        Assert.Equal(
            "Authentication.InvalidProof",
            await CodeAsync(() =>
                service.RedeemStepUpAsync(
                    token,
                    f.Subject,
                    null,
                    AuthenticationAssurance.Primary,
                    default
                )
            )
        );
        token = await StepUpProofAsync(f, service, scope);
        VerifiedAuthentication verified = (
            await service.RedeemStepUpAsync(
                token,
                f.Subject,
                null,
                AuthenticationAssurance.Primary,
                default
            )
        )!;
        Assert.Equal(AuthenticationAssurance.Primary, verified.Assurance);
    }

    [Fact]
    public async Task StepUpOverlayRaisesTheSameSubjectAndBindingOnly()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, AuthenticationActorScope scope) =
            Service(f);
        var requirement = new AssuranceRequirement(
            AuthenticationAssurance.MultiFactor,
            TimeSpan.FromMinutes(5)
        );
        AuthenticationActor session = await ActorAsync(
            f,
            f.Clock.GetUtcNow().AddHours(-1),
            AuthenticationAssurance.Primary
        );
        f.Authority.Actor = session;
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(requirement, false)
            )
        );

        scope.SetStepUp(
            new(
                f.Subject,
                AuthenticationAssurance.MultiFactor,
                f.Clock.GetUtcNow(),
                session.SecurityVersion!.Value
            ),
            AuthenticationAssurance.Primary,
            Binding
        );
        Assert.NotNull(scope.StepUp);
        // The authority actor and a seam actor both carry the proof.
        await service.RequireCurrentAssuranceAsync(requirement, false);
        await scope.RunAsAsync(session, () =>
            service.RequireCurrentAssuranceAsync(requirement, false)
        );
        Assert.Throws<InvalidOperationException>(() =>
            scope.SetStepUp(
                scope.StepUp!,
                AuthenticationAssurance.Primary,
                Binding
            )
        );

        // A stale security version is left as it is.
        f.Authority.Actor = session with
        {
            SecurityVersion = session.SecurityVersion - 1,
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(requirement, false)
            )
        );

        // Another subject is left as it is.
        f.Authority.Actor = session with
        {
            Subject = new("cloud", TestUserIds.Of("user-2")),
        };
        Assert.Equal(
            "Authentication.ReauthenticationRequired",
            await CodeAsync(() =>
                service.RequireCurrentAssuranceAsync(requirement, false)
            )
        );

        // The same subject on another binding is a host bug.
        f.Authority.Actor = session with { SessionBinding = "other-binding" };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.RequireCurrentAssuranceAsync(requirement, false)
        );
    }

    [Fact]
    public async Task StepUpOverlayNeverLowersTheActor()
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, AuthenticationActorScope scope) =
            Service(f);
        f.Authority.StepUpAssurance = AuthenticationAssurance.MultiFactor;
        AuthenticationActor session = await ActorAsync(
            f,
            f.Clock.GetUtcNow().AddMinutes(-1),
            AuthenticationAssurance.MultiFactor
        );
        f.Authority.Actor = session;
        // A fresh Primary proof on a MultiFactor session is not applied.
        scope.SetStepUp(
            new(
                f.Subject,
                AuthenticationAssurance.Primary,
                f.Clock.GetUtcNow(),
                session.SecurityVersion!.Value
            ),
            AuthenticationAssurance.MultiFactor,
            Binding
        );

        await service.RequireCurrentAssuranceAsync(
            new(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5)),
            false
        );
        // Nor on a higher host actor than the session it was redeemed for.
        var lower = new AuthenticationActorScope();
        var service2 = new StrongAuthenticationService(
            f.Store,
            f.Authority,
            Options(),
            f.Clock,
            lower
        );
        lower.SetStepUp(
            new(
                f.Subject,
                AuthenticationAssurance.Primary,
                f.Clock.GetUtcNow(),
                session.SecurityVersion!.Value
            ),
            AuthenticationAssurance.Primary,
            Binding
        );
        await service2.RequireCurrentAssuranceAsync(
            new(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5)),
            false
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ARedeemedPrimaryProofSaysWhetherItCameFromARecentProviderSession(
        bool? recent
    )
    {
        await using var f = new PasswordFixture();
        await f.InitializeAsync();
        await f.SeedAsync();
        (StrongAuthenticationService service, AuthenticationActorScope scope) =
            Service(f);
        AuthenticationAccount account = await f.AccountAsync();
        AuthenticationActor actor = await ActorAsync(
            f,
            f.Clock.GetUtcNow(),
            AuthenticationAssurance.Primary
        );
        // null: the overload without the flag, a fresh-login proof.
        AuthenticationTicket ticket = await scope.RunAsAsync(actor, () =>
            recent is { } flag
                ? service.CompletePrimaryStepUpAsync(
                    account.CredentialVersion,
                    account.SessionVersion,
                    flag
                )
                : service.CompletePrimaryStepUpAsync(
                    account.CredentialVersion,
                    account.SessionVersion
                )
        );
        bool expected = recent == true;
        Assert.Equal(
            expected ? 1 : 0,
            await f.AuditCountAsync("Authentication.VerifiedRecentSession")
        );
        f.Authority.Actor = actor;
        VerifiedAuthentication verified = await service.RedeemAsync(
            ticket.Token,
            f.Subject,
            AuthenticationPurpose.StepUp
        );
        Assert.Equal(StrongAuthenticationMethods.Primary, verified.Method);
        Assert.Equal(expected, verified.RecentProviderSession);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OnlyARecentProviderSessionCompletionWritesTheMarker(bool recent)
    {
        AuthenticationCompletion completion = new(
            new('a', 64),
            StrongAuthenticationMethods.Primary,
            "app",
            Binding,
            AuthenticationPurpose.StepUp,
            AuthenticationAssurance.Primary,
            DateTimeOffset.UnixEpoch,
            DateTimeOffset.UnixEpoch.AddMinutes(1),
            1
        )
        {
            RecentProviderSession = recent,
        };
        string json = JsonSerializer.Serialize(completion);
        // A fresh-login, password, passkey or TOTP proof keeps the 0.33.1 shape.
        Assert.Equal(
            recent,
            json.Contains("RecentProviderSession", StringComparison.Ordinal)
        );
        Assert.Equal(
            completion,
            JsonSerializer.Deserialize<AuthenticationCompletion>(json)
        );
    }

    private static (
        StrongAuthenticationService,
        AuthenticationActorScope
    ) Service(PasswordFixture f)
    {
        var scope = new AuthenticationActorScope();
        return (
            new StrongAuthenticationService(
                f.Store,
                f.Authority,
                Options(),
                f.Clock,
                scope
            ),
            scope
        );
    }

    private static IOptions<StrongAuthenticationOptions> Options() =>
        Microsoft.Extensions.Options.Options.Create(
            new StrongAuthenticationOptions
            {
                Authority = "cloud",
                Issuer = "Test product",
                Methods =
                    StrongAuthenticationMethods.Primary
                    | StrongAuthenticationMethods.Totp,
            }
        );

    private static async Task<AuthenticationActor> ActorAsync(
        PasswordFixture f,
        DateTimeOffset authenticatedAt,
        AuthenticationAssurance assurance
    ) =>
        new(
            f.Subject,
            Binding,
            authenticatedAt,
            assurance,
            (await f.AccountAsync()).SecurityVersion
        );

    private static async Task<string> StepUpProofAsync(
        PasswordFixture f,
        StrongAuthenticationService service,
        AuthenticationActorScope scope
    )
    {
        AuthenticationAccount account = await f.AccountAsync();
        AuthenticationTicket ticket = await scope.RunAsAsync(
            await ActorAsync(
                f,
                f.Clock.GetUtcNow(),
                AuthenticationAssurance.Primary
            ),
            () =>
                service.CompletePrimaryStepUpAsync(
                    account.CredentialVersion,
                    account.SessionVersion
                )
        );
        return ticket.Token;
    }

    private static async Task<string> CodeAsync(Func<Task> action) =>
        (await Assert.ThrowsAsync<StrongAuthenticationException>(action)).Code;
}
