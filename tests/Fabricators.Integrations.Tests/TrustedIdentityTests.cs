using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Authentication;
using Fabricators.Authentication.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using AuthenticationContext = Fabricators.Integrations.Tests.StrongAuthenticationTests.AuthenticationContext;

namespace Fabricators.Integrations.Tests;

public sealed class TrustedIdentityTests
{
    [Fact]
    public async Task CommitRecordsAnOpaqueActorKeyOnItsAudit()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        Assert.True(
            await f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(f.Subject),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = "operator:42",
                },
                default
            )
        );
        await f.EnrollTotpAsync();
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        AuthenticationAuditRecord[] audit = await context
            .Set<AuthenticationAuditRecord>()
            .AsNoTracking()
            .ToArrayAsync();
        Assert.Equal(
            "operator:42",
            Assert
                .Single(audit, row =>
                    row.EventCode == "Authentication.SubjectInitialized"
                )
                .ActorKey
        );
        Assert.Null(
            Assert
                .Single(audit, row =>
                    row.EventCode == "Authentication.TotpEnrolled"
                )
                .ActorKey
        );
    }

    [Theory]
    [InlineData("")]
    [InlineData("ops@example.com")]
    [InlineData("Jane Doe")]
    [InlineData("key\n1")]
    public async Task ActorKeysThatCouldCarryPersonalDataAreRejected(
        string actor
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        await f.InitializeAsync();
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(f.Subject),
                    -1,
                    null,
                    f.Clock.GetUtcNow(),
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = actor,
                },
                default
            )
        );
        Assert.Throws<StrongAuthenticationException>(() =>
            AuthenticationRules.ActorKey(new string('a', 129))
        );
        await using AuthenticationContext context = f.Factory.CreateDbContext();
        Assert.False(await context.Set<AuthenticationAuditRecord>().AnyAsync());
    }
}
