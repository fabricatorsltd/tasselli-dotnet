using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

// The proof the login flow mints for a remembered factor: each condition the
// service holds on its own, with every other one satisfied.
public sealed class RememberedProofSurvivorTests
{
    private static readonly AuthenticationSubject Other = new(
        "cloud",
        TestUserIds.Of("user-2")
    );

    [Fact]
    public async Task AGrantOfTheSubjectAtTheCurrentVersionsMintsAProof()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);

        AuthenticationTicket proof =
            await f.Service.CompleteRememberedLoginAsync(
                epoch,
                grant,
                grant.FactorVerifiedAt,
                default
            );

        Assert.False(string.IsNullOrEmpty(proof.Token));
    }

    [Fact]
    public async Task AGrantOfAnotherSubjectMintsNoProof()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);

        await InvalidProofAsync(f, epoch, grant with { Subject = Other });
    }

    [Theory]
    [InlineData(StrongAuthenticationMethods.Recovery)]
    [InlineData(StrongAuthenticationMethods.Primary)]
    [InlineData(StrongAuthenticationMethods.None)]
    public async Task AGrantOfAnotherKindOfFactorMintsNoProof(
        StrongAuthenticationMethods method
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);

        await InvalidProofAsync(f, epoch, grant with { Method = method });
    }

    [Fact]
    public async Task AnActorBelowPrimaryMintsNoProof()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);
        f.Authority.Actor = f.Authority.Actor with
        {
            Assurance = AuthenticationAssurance.None,
        };

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Service.CompleteRememberedLoginAsync(
                    epoch,
                    grant,
                    grant.FactorVerifiedAt,
                    default
                )
            );

        Assert.Equal("Authentication.PrimaryRequired", error.Code);
    }

    [Fact]
    public async Task AHostThatNoLongerAdmitsTheFactorKindMintsNoProof()
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);
        StrongAuthenticationService recoveryOnly = f.CreateService(
            StrongAuthenticationMethods.Recovery
        );

        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                recoveryOnly.CompleteRememberedLoginAsync(
                    epoch,
                    grant,
                    grant.FactorVerifiedAt,
                    default
                )
            );

        Assert.Equal("Authentication.MethodUnavailable", error.Code);
    }

    [Theory]
    [InlineData(1, 0, 0)]
    [InlineData(0, 1, 0)]
    [InlineData(0, 0, 1)]
    public async Task AnAccountThatMovedPastTheLoginEpochMintsNoProof(
        long security,
        long session,
        long credential
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);

        // The grant is at the account's versions, the login is not.
        await InvalidProofAsync(
            f,
            new LoginEpoch(
                epoch.SecurityVersion + security,
                epoch.SessionVersion + session,
                epoch.CredentialVersion + credential
            ),
            grant
        );
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(0, 1)]
    public async Task AGrantIssuedAtOtherVersionsMintsNoProof(
        long security,
        long credential
    )
    {
        await using var f =
            new StrongAuthenticationTests.AuthenticationFixture();
        (LoginEpoch epoch, RememberedFactorGrant grant) = await SeedAsync(f);

        // Only one of the two versions differs, the login epoch is current.
        await InvalidProofAsync(
            f,
            epoch,
            grant with
            {
                SecurityVersion = grant.SecurityVersion + security,
                CredentialVersion = grant.CredentialVersion + credential,
            }
        );
    }

    private static async Task InvalidProofAsync(
        StrongAuthenticationTests.AuthenticationFixture f,
        LoginEpoch epoch,
        RememberedFactorGrant grant
    )
    {
        StrongAuthenticationException error =
            await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
                f.Service.CompleteRememberedLoginAsync(
                    epoch,
                    grant,
                    grant.FactorVerifiedAt,
                    default
                )
            );

        Assert.Equal("Authentication.InvalidProof", error.Code);
    }

    // An account with a TOTP, the login epoch at its versions and a grant for
    // the same versions.
    private static async Task<(
        LoginEpoch Epoch,
        RememberedFactorGrant Grant
    )> SeedAsync(StrongAuthenticationTests.AuthenticationFixture f)
    {
        await f.InitializeAsync();
        await f.EnrollTotpAsync();
        AuthenticationAccount account = (
            await f.Store.ReadAsync(f.Subject, default)
        )!;
        DateTimeOffset now = f.Clock.GetUtcNow();
        return (
            new LoginEpoch(
                account.SecurityVersion,
                account.SessionVersion,
                account.CredentialVersion
            ),
            new RememberedFactorGrant(
                Guid.NewGuid(),
                f.Subject,
                "office",
                "fingerprint",
                StrongAuthenticationMethods.Totp,
                now,
                now.AddDays(1),
                account.SecurityVersion,
                account.CredentialVersion,
                now
            )
        );
    }
}
