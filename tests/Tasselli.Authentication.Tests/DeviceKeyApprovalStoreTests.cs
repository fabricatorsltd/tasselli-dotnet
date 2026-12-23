using Microsoft.EntityFrameworkCore;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;
using AuthenticationContext = Tasselli.Integrations.Tests.StrongAuthenticationTests.AuthenticationContext;

namespace Tasselli.Integrations.Tests;

// UpdateChallengeAsync of the EF store (RFC 0011): one conditional rewrite of
// a challenge row, over SQLite and over a server.
public sealed class DeviceKeyApprovalStoreTests
    : IAsyncLifetime,
        IAsyncDisposable
{
    private StrongAuthenticationTests.AuthenticationFixture _f = new();

    private DateTimeOffset Now => _f.Clock.GetUtcNow();

    public Task InitializeAsync() => _f.InitializeAsync();

    Task IAsyncLifetime.DisposeAsync() => _f.DisposeAsync().AsTask();

    public ValueTask DisposeAsync() => _f.DisposeAsync();

    [Fact]
    public async Task AnUpdateStoresTheWholeChallengeAndRaisesTheVersion()
    {
        AuthenticationChallenge created = await CreatedAsync();
        AuthenticationChallenge changed = created with
        {
            VerifierState = "after",
            Attempts = 2,
            ExpiresAt = created.ExpiresAt.AddMinutes(1),
        };

        Assert.True(await UpdateAsync(changed, 0, "Test.Moved"));

        Assert.Equal(changed with { Version = 1 }, await ReadAsync(created.Id));
        Assert.Equal(["Test.Moved"], await AuditAsync());
    }

    [Fact]
    public async Task AnUpdateWithoutAnEventWritesNoAudit()
    {
        AuthenticationChallenge created = await CreatedAsync();

        Assert.True(await UpdateAsync(created, 0));

        Assert.Empty(await AuditAsync());
    }

    [Fact]
    public async Task AStaleMissingMovedOrExpiredChallengeIsLeftAsItIs()
    {
        AuthenticationChallenge created = await CreatedAsync();
        AuthenticationChallenge changed = created with
        {
            VerifierState = "after",
        };

        Assert.False(await UpdateAsync(changed, 1, "Test.Moved"));
        Assert.False(
            await UpdateAsync(
                changed with
                {
                    Id = AuthenticationRules.Token(),
                },
                0,
                "Test.Moved"
            )
        );
        Assert.False(
            await UpdateAsync(
                changed with
                {
                    CreatedAt = created.CreatedAt.AddSeconds(1),
                },
                0,
                "Test.Moved"
            )
        );
        Assert.Equal(created, await ReadAsync(created.Id));

        // A longer expiry in the new state does not revive a row that ended.
        _f.Clock.Advance(TimeSpan.FromMinutes(2));
        Assert.False(
            await UpdateAsync(
                changed with
                {
                    ExpiresAt = Now.AddMinutes(2),
                },
                0,
                "Test.Moved"
            )
        );
        Assert.Equal(created, await ReadAsync(created.Id));
        Assert.Empty(await AuditAsync());
    }

    [Fact]
    public async Task AClaimedOrConsumedChallengeIsNotUpdated()
    {
        AuthenticationChallenge created = await CreatedAsync();
        AuthenticationChallenge claimed = (
            await _f.Store.TryReserveAttemptAsync(created, Now, 5, default)
        )!;

        Assert.False(await UpdateAsync(created, claimed.Version, "Test.Moved"));

        Assert.True(
            await _f.Store.TryCommitAsync(
                new(
                    AuthenticationRules.Empty(_f.Subject),
                    -1,
                    claimed,
                    Now,
                    5,
                    "Test.Consumed"
                ),
                default
            )
        );
        Assert.False(
            await UpdateAsync(created, claimed.Version + 1, "Test.Moved")
        );
        Assert.Equal(["Test.Consumed"], await AuditAsync());
    }

    [Fact]
    public async Task ConcurrentUpdatesOfOneVersionHaveOneWinnerAndOneAudit()
    {
        AuthenticationChallenge created = await CreatedAsync();

        bool[] won = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                    Task.Run(() =>
                        UpdateAsync(
                            created with
                            {
                                VerifierState = "winner-" + index,
                            },
                            0,
                            "Test.Moved"
                        )
                    )
                )
        );

        Assert.Single(won, value => value);
        Assert.Equal(
            "winner-" + Array.IndexOf(won, true),
            (await ReadAsync(created.Id))!.VerifierState
        );
        Assert.Equal(["Test.Moved"], await AuditAsync());
    }

    [Fact]
    public async Task ADerivedIdIsInsertedAndALiveRowIsLeftAsItIs()
    {
        AuthenticationChallenge first = Challenge("first");

        Assert.True(await UpdateAsync(first, -1, "Test.Moved"));
        Assert.False(
            await UpdateAsync(
                first with
                {
                    VerifierState = "second",
                },
                -1,
                "Test.Moved"
            )
        );

        Assert.Equal(first, await ReadAsync(first.Id));
        Assert.Equal(["Test.Moved"], await AuditAsync());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AnExpiredRowOfADerivedIdIsTakenOver(bool consumed)
    {
        AuthenticationChallenge first = Challenge("first");
        Assert.True(await UpdateAsync(first, -1));
        long version = 0;
        if (consumed)
        {
            version = (
                await _f.Store.TryReserveAttemptAsync(first, Now, 5, default)
            )!.Version;
        }
        _f.Clock.Advance(TimeSpan.FromMinutes(2));
        AuthenticationChallenge second = Challenge("second") with
        {
            Id = first.Id,
        };

        Assert.True(await UpdateAsync(second, -1));

        Assert.Equal(
            second with
            {
                Version = version + 1,
            },
            await ReadAsync(first.Id)
        );
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConcurrentStoresOfADerivedIdHaveOneWinner(bool expired)
    {
        AuthenticationChallenge first = Challenge("first");
        if (expired)
        {
            Assert.True(await UpdateAsync(first, -1));
            _f.Clock.Advance(TimeSpan.FromMinutes(2));
        }

        bool[] won = await Task.WhenAll(
            Enumerable
                .Range(0, 8)
                .Select(index =>
                    Task.Run(() =>
                        UpdateAsync(
                            Challenge("winner-" + index) with
                            {
                                Id = first.Id,
                            },
                            -1
                        )
                    )
                )
        );

        Assert.Single(won, value => value);
        Assert.Equal(
            "winner-" + Array.IndexOf(won, true),
            (await ReadAsync(first.Id))!.VerifierState
        );
    }

    [Fact]
    public Task AnErasureDeletesTheApprovalAndThePointerOfItsSubject() =>
        EraseAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnErasureDeletesTheApprovalAndThePointerOfItsSubject() =>
        EraseAsync(true);

    [Fact]
    public Task ASessionElevatedByAnApprovalReadsBackItsWindow() =>
        ElevateAsync(false);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresASessionElevatedByAnApprovalReadsBackItsWindow() =>
        ElevateAsync(true);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUpdateStoresTheWholeChallengeAndRaisesTheVersion() =>
        OnServerAsync(AnUpdateStoresTheWholeChallengeAndRaisesTheVersion);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAnUpdateWithoutAnEventWritesNoAudit() =>
        OnServerAsync(AnUpdateWithoutAnEventWritesNoAudit);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAStaleMissingMovedOrExpiredChallengeIsLeftAsItIs() =>
        OnServerAsync(AStaleMissingMovedOrExpiredChallengeIsLeftAsItIs);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresAClaimedOrConsumedChallengeIsNotUpdated() =>
        OnServerAsync(AClaimedOrConsumedChallengeIsNotUpdated);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresConcurrentUpdatesOfOneVersionHaveOneWinnerAndOneAudit() =>
        OnServerAsync(ConcurrentUpdatesOfOneVersionHaveOneWinnerAndOneAudit);

    [PostgresFact, Trait("Category", "Postgres")]
    public Task PostgresADerivedIdIsInsertedAndALiveRowIsLeftAsItIs() =>
        OnServerAsync(ADerivedIdIsInsertedAndALiveRowIsLeftAsItIs);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAnExpiredRowOfADerivedIdIsTakenOver()
    {
        await OnServerAsync(() => AnExpiredRowOfADerivedIdIsTakenOver(false));
        await OnServerAsync(() => AnExpiredRowOfADerivedIdIsTakenOver(true));
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresConcurrentStoresOfADerivedIdHaveOneWinner()
    {
        await OnServerAsync(() =>
            ConcurrentStoresOfADerivedIdHaveOneWinner(false)
        );
        await OnServerAsync(() =>
            ConcurrentStoresOfADerivedIdHaveOneWinner(true)
        );
    }

    [Fact]
    public async Task AStoreWithoutTheMemberRefusesTheUpdate()
    {
        IStrongAuthenticationStore store = new BareStore();

        await Assert.ThrowsAsync<NotSupportedException>(() =>
            store.UpdateChallengeAsync(Challenge("x"), 0, Now, null, default)
        );
    }

    private async Task EraseAsync(bool postgres)
    {
        await using ErasureHarness h = await ErasureHarness.CreateAsync(
            postgres
        );
        DateTimeOffset now = h.F.Clock.GetUtcNow();
        foreach (AuthenticationSubject subject in new[] { h.A, h.B })
        {
            AuthenticationChallenge approval = Challenge("approval") with
            {
                Subject = subject,
                CreatedAt = now,
                ExpiresAt = now.AddMinutes(2),
            };
            await h.F.Store.CreateChallengeAsync(approval, default);
            Assert.True(
                await h.F.Store.UpdateChallengeAsync(
                    approval with
                    {
                        Id = AuthenticationRules.Hash("pointer:" + subject),
                    },
                    -1,
                    now,
                    null,
                    default
                )
            );
        }

        SubjectErasureReport report = await h.Eraser()
            .EraseAsync(new(h.A, "staff-1"), default);

        Assert.Equal(SubjectErasureStatus.Completed, report.Status);
        Assert.Equal(0, await h.ChallengesOfAsync(h.A));
        Assert.Equal(2, await h.ChallengesOfAsync(h.B));
    }

    private static async Task ElevateAsync(bool postgres)
    {
        await using var f = new SessionFixture(postgres);
        await f.InitializeAsync();
        f.Principals.Policy = f.Principals.Policy with
        {
            Methods =
                f.Principals.Policy.Methods
                | StrongAuthenticationMethods.DeviceKeyApproval,
            ElevationLifetime = TimeSpan.FromMinutes(5),
        };
        SessionGrant grant = await f.LoginAsync();
        AuthenticationAccount account = (
            await f.Base.Store.ReadAsync(f.Base.Subject, default)
        )!;
        DateTimeOffset now = f.Base.Clock.GetUtcNow();
        Assert.True(
            await f.Base.Store.TryCommitAsync(
                new(
                    account with
                    {
                        Completions =
                        [
                            new(
                                AuthenticationRules.Hash("proof"),
                                StrongAuthenticationMethods.DeviceKeyApproval,
                                "test-product",
                                grant.Binding,
                                AuthenticationPurpose.StepUp,
                                AuthenticationAssurance.MultiFactor,
                                now,
                                now.AddMinutes(1),
                                account.SecurityVersion,
                                account.SessionVersion
                            ),
                        ],
                    },
                    account.Version,
                    null,
                    now,
                    1,
                    "Test.Seeded"
                ),
                default
            )
        );

        await f.Sessions.ElevateAsync(
            grant.AccessToken,
            f.Client(grant),
            "proof"
        );

        SessionElevation? elevation = (
            await f.Sessions.AuthenticateAsync(
                grant.AccessToken,
                f.Client(grant)
            )
        )
            .Session
            .Elevation;
        Assert.Equal(
            StrongAuthenticationMethods.DeviceKeyApproval,
            elevation!.Method
        );
    }

    // The same body over a new database of the test server.
    private async Task OnServerAsync(Func<Task> body)
    {
        await _f.DisposeAsync();
        _f = new(postgres: true);
        await _f.InitializeAsync();
        await body();
    }

    private AuthenticationChallenge Challenge(string state) =>
        new(
            AuthenticationRules.Token(),
            _f.Subject.Authority,
            _f.Subject,
            "portal",
            "browser-binding",
            AuthenticationPurpose.DeviceKeyApproval,
            StrongAuthenticationMethods.DeviceKeyApproval,
            AuthenticationAssurance.MultiFactor,
            0,
            state,
            Now,
            Now.AddMinutes(2),
            0,
            0
        );

    private async Task<AuthenticationChallenge> CreatedAsync()
    {
        AuthenticationChallenge challenge = Challenge("before");
        await _f.Store.CreateChallengeAsync(challenge, default);
        return challenge;
    }

    private Task<bool> UpdateAsync(
        AuthenticationChallenge challenge,
        long version,
        string? eventCode = null
    ) =>
        _f.Store.UpdateChallengeAsync(
            challenge,
            version,
            Now,
            eventCode,
            default
        );

    private Task<AuthenticationChallenge?> ReadAsync(string id) =>
        _f.Store.ReadChallengeAsync(id, default);

    private async Task<string[]> AuditAsync()
    {
        await using AuthenticationContext context =
            _f.Factory.CreateDbContext();
        return await context
            .Set<AuthenticationAuditRecord>()
            .Select(row => row.EventCode)
            .ToArrayAsync();
    }

    // A host store written before the member existed.
    private sealed class BareStore : IStrongAuthenticationStore
    {
        public Task<AuthenticationAccount?> ReadAsync(
            AuthenticationSubject subject,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task<AuthenticationAccount?> FindByPasskeyAsync(
            string authority,
            string credentialId,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task CreateChallengeAsync(
            AuthenticationChallenge challenge,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task<AuthenticationChallenge?> ReadChallengeAsync(
            string challengeId,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task<AuthenticationChallenge?> TryReserveAttemptAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task<bool> TryCommitAsync(
            AuthenticationCommit commit,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();

        public Task RegisterFailureAsync(
            AuthenticationChallenge challenge,
            DateTimeOffset now,
            int maximumAttempts,
            CancellationToken cancellationToken
        ) => throw new NotImplementedException();
    }
}
