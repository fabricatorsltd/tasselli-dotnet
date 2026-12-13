using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Composition with existing policy: the decision a login
// continuation carries as primitives, how a later step folds into it, and how
// the store keeps it.
public sealed class LoginAccessStateTests
{
    [Theory]
    [InlineData(AccessOutcome.Allow, AccessOutcome.Deny, AccessOutcome.Deny)]
    [InlineData(AccessOutcome.Deny, AccessOutcome.Allow, AccessOutcome.Deny)]
    [InlineData(
        AccessOutcome.RequireMultiFactor,
        AccessOutcome.Allow,
        AccessOutcome.RequireMultiFactor
    )]
    [InlineData(
        AccessOutcome.Allow,
        AccessOutcome.RequireMultiFactor,
        AccessOutcome.RequireMultiFactor
    )]
    [InlineData(
        AccessOutcome.RequireMultiFactor,
        AccessOutcome.Deny,
        AccessOutcome.Deny
    )]
    [InlineData(AccessOutcome.Allow, AccessOutcome.Allow, AccessOutcome.Allow)]
    public void TheStrictestOutcomeOfTheStepsApplies(
        AccessOutcome first,
        AccessOutcome second,
        AccessOutcome expected
    )
    {
        LoginAccessState stored = LoginAccess.Fold(null, true, Step(first));

        LoginAccessState folded = LoginAccess.Fold(stored, false, Step(second));

        Assert.Equal((int)expected, folded.Outcome);
    }

    [Fact]
    public void TheShortestStepUpAgeWinsAmongFreshStepUps()
    {
        LoginAccessState stored = LoginAccess.Fold(
            null,
            true,
            Step(AccessOutcome.RequireFreshStepUp, age: TimeSpan.FromMinutes(5))
        );

        LoginAccessState folded = LoginAccess.Fold(
            stored,
            false,
            Step(AccessOutcome.RequireFreshStepUp, age: TimeSpan.FromMinutes(1))
        );

        Assert.Equal((int)AccessOutcome.RequireFreshStepUp, folded.Outcome);
        Assert.Equal(
            TimeSpan.FromMinutes(1).Ticks,
            folded.StepUpMaximumAgeTicks
        );
        Assert.True(LoginAccess.RequiresMultiFactor(folded));
    }

    [Fact]
    public void AStoredStepUpAgeIsKeptAndOnlyAStepUpCarriesOne()
    {
        LoginAccessState fresh = LoginAccess.Fold(
            null,
            true,
            Step(AccessOutcome.RequireFreshStepUp, age: TimeSpan.FromMinutes(5))
        );
        LoginAccessState multiFactor = LoginAccess.Fold(
            null,
            true,
            Step(AccessOutcome.RequireMultiFactor)
        );

        Assert.Equal(
            TimeSpan.FromMinutes(5).Ticks,
            LoginAccess
                .Fold(
                    fresh,
                    false,
                    Step(
                        AccessOutcome.RequireFreshStepUp,
                        age: TimeSpan.FromMinutes(10)
                    )
                )
                .StepUpMaximumAgeTicks
        );
        Assert.Null(
            LoginAccess
                .Fold(multiFactor, false, Step(AccessOutcome.Allow))
                .StepUpMaximumAgeTicks
        );
    }

    [Fact]
    public void TheHostZoneIsKeptOnlyWhileEveryStepSharesIt()
    {
        LoginAccessState first = LoginAccess.Fold(
            null,
            true,
            Step(AccessOutcome.Allow, "office")
        );
        Assert.Equal("office", first.HostZoneId);

        LoginAccessState same = LoginAccess.Fold(
            first,
            false,
            Step(AccessOutcome.Allow, "office")
        );
        Assert.Equal("office", same.HostZoneId);

        LoginAccessState moved = LoginAccess.Fold(
            first,
            false,
            Step(AccessOutcome.Allow, "branch")
        );
        Assert.Null(moved.HostZoneId);

        LoginAccessState outside = LoginAccess.Fold(
            first,
            false,
            Step(AccessOutcome.Allow, null)
        );
        Assert.Null(outside.HostZoneId);

        // Once lost it stays lost, whatever a later step says.
        Assert.Null(
            LoginAccess
                .Fold(outside, false, Step(AccessOutcome.Allow, "office"))
                .HostZoneId
        );
    }

    [Fact]
    public void AContinuationFromBeforeTheUpgradeIsJudgedAloneAndSharesNoZone()
    {
        LoginAccessState folded = LoginAccess.Fold(
            null,
            false,
            Step(AccessOutcome.RequireMultiFactor, "office")
        );

        Assert.Equal((int)AccessOutcome.RequireMultiFactor, folded.Outcome);
        Assert.Null(folded.HostZoneId);
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(4)]
    [InlineData(99)]
    public void AStoredOutcomeOutsideTheDefinedOnesDenies(int outcome)
    {
        var stored = new LoginAccessState(outcome, "r", null, "office");

        LoginAccessState folded = LoginAccess.Fold(
            stored,
            false,
            Step(AccessOutcome.Allow)
        );

        // Read as it is, as the finish and the receipt replay read it, and
        // folded with a later Allow: both fail closed.
        Assert.True(LoginAccess.Denies(stored));
        Assert.Equal((int)AccessOutcome.Deny, folded.Outcome);
        Assert.True(LoginAccess.Denies(folded));
    }

    [Fact]
    public async Task TheStoreKeepsTheDecisionAndReadsARowWrittenWithoutOne()
    {
        await using LoginHost host = await LoginHost.StartAsync();
        await host.SeedAsync();
        using IServiceScope scope = host.App.Services.CreateScope();
        ILoginContinuationStore store =
            scope.ServiceProvider.GetRequiredService<ILoginContinuationStore>();
        DateTimeOffset now = host.F.Clock.GetUtcNow();
        var access = new LoginAccessState(
            (int)AccessOutcome.RequireFreshStepUp,
            "rule-1",
            TimeSpan.FromMinutes(2).Ticks,
            "office"
        );
        var id = Guid.NewGuid();
        await store.CreateAsync(
            new LoginContinuation(
                id,
                new string('a', 64),
                host.F.Subject,
                "app",
                new string('b', 64),
                LoginMethods.Password,
                now,
                new(0, 0, 0),
                StrongAuthenticationMethods.None,
                now,
                now.AddMinutes(10)
            )
            {
                Access = access,
            },
            default
        );

        Assert.Equal(access, (await store.FindAsync(id, default))!.Access);

        // The payload as an earlier version wrote it, without the member.
        await using (PasswordContext context = host.F.Factory.CreateDbContext())
        {
            LoginContinuationRecord row = await context
                .Set<LoginContinuationRecord>()
                .SingleAsync(value => value.Id == id);
            string purpose = "login-continuation:" + id.ToString("N");
            JsonNode payload = JsonNode.Parse(
                host.F.StateProtector.Unprotect(purpose, row.ProtectedPayload)
            )!;
            Assert.True(payload.AsObject().Remove("Access"));
            row.ProtectedPayload = host.F.StateProtector.Protect(
                purpose,
                payload.ToJsonString()
            );
            await context.SaveChangesAsync();
        }

        Assert.Null((await store.FindAsync(id, default))!.Access);
    }

    private static LoginAccessResult Step(
        AccessOutcome outcome,
        string? zone = "office",
        string? rule = null,
        TimeSpan? age = null
    ) =>
        new(
            outcome == AccessOutcome.Allow
                ? AccessDecision.Allowed
                : new(outcome, rule ?? "r", null, AccessReason.Rule, age),
            zone
        );
}
