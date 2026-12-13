using System.Net;
using System.Reflection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// RememberedFactorAccess without a database: the shape of a secret, the scope
// offered, what an issue asks of the store, and each way a presented grant
// is refused, counted or lost to a store that fails.
public sealed class RememberedFactorAccessSurvivorTests
{
    private const string Office = "198.51.100.10";
    private const string Elsewhere = "203.0.113.5";
    private static readonly string Secret = new('a', 43);
    private static readonly TimeSpan MaximumAge = TimeSpan.FromHours(12);
    private static readonly LoginEpoch Epoch = new(1, 2, 3);

    private const StrongAuthenticationMethods Offered =
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Recovery;

    [Fact]
    public void OnlyASecretOfTheIssuedShapeIsPresented()
    {
        string valid = new('a', 43);
        string mixed = "-_" + new string('Z', 20) + new string('9', 21);
        Assert.Equal(43, mixed.Length);

        Assert.Equal(valid, RememberedFactorAccess.Shaped(valid));
        Assert.Equal(mixed, RememberedFactorAccess.Shaped(mixed));
        Assert.Null(RememberedFactorAccess.Shaped(null));
        Assert.Null(RememberedFactorAccess.Shaped(""));
        Assert.Null(RememberedFactorAccess.Shaped(new string('a', 42)));
        Assert.Null(RememberedFactorAccess.Shaped(new string('a', 44)));
        // One foreign character anywhere is no secret: the first, the last
        // and the middle.
        foreach (char foreign in new[] { '.', '=', '+', '/', ' ', '\u00e9' })
        {
            Assert.Null(RememberedFactorAccess.Shaped(foreign + valid[1..]));
            Assert.Null(RememberedFactorAccess.Shaped(valid[1..] + foreign));
            Assert.Null(
                RememberedFactorAccess.Shaped(
                    valid[..20] + foreign + valid[21..]
                )
            );
        }
    }

    [Theory]
    [InlineData(StrongAuthenticationMethods.Recovery, null)]
    [InlineData(StrongAuthenticationMethods.None, null)]
    [InlineData(StrongAuthenticationMethods.Totp, "zone")]
    [InlineData(StrongAuthenticationMethods.Passkey, "zone")]
    [InlineData(
        StrongAuthenticationMethods.Totp | StrongAuthenticationMethods.Recovery,
        "zone"
    )]
    public void AGrantIsOfferedOnlyWithARealTotpOrPasskeyAmongTheFactors(
        StrongAuthenticationMethods methods,
        string? scope
    )
    {
        RememberedFactorAccess access = Access(new Store());

        Assert.Equal(scope, access.OfferedScope(State("office"), methods));
    }

    [Fact]
    public void TheScopeFollowsTheZoneTheLoginWasInside()
    {
        StrongAuthenticationMethods totp = StrongAuthenticationMethods.Totp;

        Assert.Null(Access(new Store()).OfferedScope(null, totp));
        Assert.Null(Access(new Store()).OfferedScope(State(null), totp));
        Assert.Null(Access(new Store()).OfferedScope(State("branch"), totp));
        Assert.Equal(
            "anyNetwork",
            Access(new Store(), anyNetwork: true)
                .OfferedScope(State(null), totp)
        );
        Assert.Equal(
            "zone",
            Access(new Store(), anyNetwork: true)
                .OfferedScope(State("office"), totp)
        );
    }

    [Fact]
    public async Task AGrantIssuedInAZoneCarriesTheZoneAndIsCounted()
    {
        using var metrics = new AccessMetrics();
        var store = new Store();
        RememberedFactorAccess access = Access(store);

        RememberedFactorToken? token = await access.IssueAsync(
            Subject,
            Epoch,
            State("office"),
            StrongAuthenticationMethods.Totp,
            Now,
            default
        );

        Assert.NotNull(token);
        RememberedFactorIssue issue = Assert.Single(store.Issues);
        Assert.Equal("office", issue.ZoneId);
        Assert.Equal(
            Snapshot().RelaxationZoneFingerprint("office"),
            issue.ZoneFingerprint
        );
        Assert.Equal(
            RememberedFactorAccess.Hash(token.Secret),
            issue.SecretHash
        );
        Assert.Equal(Now.AddDays(7), issue.ExpiresAt);
        Assert.Equal(1, issue.SecurityVersion);
        Assert.Equal(3, issue.CredentialVersion);
        Assert.Equal(10, issue.MaximumPerSubject);
        Assert.Equal(Now.AddDays(7), token.ExpiresAt);
        Assert.Equal(
            (
                "tasselli.access.relaxations",
                "relaxation=remembered_factor,result=issued"
            ),
            Assert.Single(metrics.Seen)
        );
    }

    [Fact]
    public async Task ANetworkFreeGrantCarriesNoZoneWhateverTheStateRemembers()
    {
        var store = new Store();
        RememberedFactorAccess access = Access(store, anyNetwork: true);

        // A zone that is no longer listed is no zone: the grant is
        // network-free.
        RememberedFactorToken? token = await access.IssueAsync(
            Subject,
            Epoch,
            State("ghost"),
            StrongAuthenticationMethods.Passkey,
            Now,
            default
        );

        Assert.NotNull(token);
        RememberedFactorIssue issue = Assert.Single(store.Issues);
        Assert.Null(issue.ZoneId);
        Assert.Null(issue.ZoneFingerprint);
        Assert.Equal(StrongAuthenticationMethods.Passkey, issue.Method);
    }

    [Fact]
    public async Task AStoreThatFailsAtIssueIsNoGrantAndIsReported()
    {
        using var metrics = new AccessMetrics();
        var reported = new List<(string, Exception)>();
        var failure = new InvalidOperationException("down");
        RememberedFactorAccess access = Access(
            new Store { IssueFailure = failure },
            onError: (operation, error) => reported.Add((operation, error))
        );

        RememberedFactorToken? token = await access.IssueAsync(
            Subject,
            Epoch,
            State("office"),
            StrongAuthenticationMethods.Totp,
            Now,
            default
        );

        Assert.Null(token);
        (string operation, Exception error) = Assert.Single(reported);
        Assert.Equal("remembered_issue", operation);
        Assert.Same(failure, error);
        (string name, string tags) = Assert.Single(metrics.Seen);
        Assert.Equal("tasselli.access.audit.errors", name);
        Assert.Equal("operation=remembered_issue", tags);
    }

    [Fact]
    public async Task AReporterThatThrowsChangesNothingAtIssue()
    {
        RememberedFactorAccess access = Access(
            new Store { IssueFailure = new InvalidOperationException("down") },
            onError: (_, _) => throw new InvalidOperationException("reporter")
        );

        Assert.Null(
            await access.IssueAsync(
                Subject,
                Epoch,
                State("office"),
                StrongAuthenticationMethods.Totp,
                Now,
                default
            )
        );
    }

    [Fact]
    public async Task AGrantInTheZoneIsUsedAndCounted()
    {
        using var metrics = new AccessMetrics();
        var store = new Store { Found = Grant() };

        RememberedFactorGrant? used = await Access(store)
            .TryUseAsync(
                Subject,
                Secret,
                Allow("office"),
                Offered,
                Epoch,
                false,
                MaximumAge,
                default
            );

        Assert.Equal(store.Found, used);
        Assert.Equal(1, store.Used);
        Assert.Empty(store.Rejections);
        Assert.Equal(
            (
                "tasselli.access.relaxations",
                "relaxation=remembered_factor,result=used"
            ),
            Assert.Single(metrics.Seen)
        );
    }

    [Fact]
    public async Task AGrantIsExpiredAtItsExpiryInstant()
    {
        var store = new Store { Found = Grant(expires: Now) };

        Assert.Null(await UseAsync(store));

        Assert.Equal(
            RememberedFactorRejection.Expired,
            Assert.Single(store.Rejections)
        );
        Assert.Equal(0, store.Used);
    }

    [Fact]
    public async Task AGrantStillHoldsAMillisecondBeforeItsExpiry()
    {
        var store = new Store
        {
            Found = Grant(expires: Now.AddMilliseconds(1)),
        };

        Assert.NotNull(await UseAsync(store));
    }

    [Fact]
    public async Task AFactorExactlyAsOldAsTheSessionMaximumStillCounts()
    {
        var store = new Store { Found = Grant(verified: Now - MaximumAge) };

        Assert.NotNull(await UseAsync(store));
        Assert.Empty(store.Rejections);

        var older = new Store
        {
            Found = Grant(
                verified: Now - MaximumAge - TimeSpan.FromMilliseconds(1)
            ),
        };

        Assert.Null(await UseAsync(older));
        Assert.Equal(
            RememberedFactorRejection.Expired,
            Assert.Single(older.Rejections)
        );
    }

    [Fact]
    public async Task AFactorVerifiedAfterNowIsExpired()
    {
        var store = new Store
        {
            Found = Grant(verified: Now.AddMilliseconds(1)),
        };

        Assert.Null(await UseAsync(store));
        Assert.Equal(
            RememberedFactorRejection.Expired,
            Assert.Single(store.Rejections)
        );
    }

    [Fact]
    public async Task ARefusedGrantIsCountedAndAuditedAndAnOutsideOneRaisesTheSignal()
    {
        using var metrics = new AccessMetrics();
        var signals = new RecordingSignalWriter();
        var store = new Store { Found = Grant() };
        RememberedFactorAccess access = Access(
            store,
            address: Elsewhere,
            signals: signals
        );

        Assert.Null(
            await access.TryUseAsync(
                Subject,
                Secret,
                Allow("office"),
                Offered,
                Epoch,
                false,
                MaximumAge,
                default
            )
        );

        Assert.Equal(
            RememberedFactorRejection.OutsideZone,
            Assert.Single(store.Rejections)
        );
        Assert.Equal(
            (
                "tasselli.access.relaxations",
                "relaxation=remembered_factor,result=rejected"
            ),
            Assert.Single(metrics.Seen)
        );
        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.remembered.outside", signal.Rule);
        Assert.Equal(SecuritySeverity.Medium, signal.Severity);
        Assert.Equal(Now, signal.OccurredAt);
        Assert.Equal(
            AuthenticationRules.SubjectKey(Subject),
            signal.SubjectKey
        );
        Assert.Equal(
            "A remembered factor was used outside its zone.",
            signal.Detail
        );
        Assert.NotEqual(Guid.Empty, signal.Id);
    }

    [Fact]
    public async Task APolicyRefusalRaisesNoSignal()
    {
        var signals = new RecordingSignalWriter();
        var store = new Store { Found = Grant() with { RevokedAt = Now } };

        Assert.Null(
            await Access(store, signals: signals)
                .TryUseAsync(
                    Subject,
                    Secret,
                    Allow("office"),
                    Offered,
                    Epoch,
                    false,
                    MaximumAge,
                    default
                )
        );

        Assert.Equal(
            RememberedFactorRejection.Policy,
            Assert.Single(store.Rejections)
        );
        Assert.Empty(signals.Signals);
    }

    [Fact]
    public async Task ARefusalThatCannotBeAuditedIsReportedAndStillRefused()
    {
        using var metrics = new AccessMetrics();
        var reported = new List<string>();
        var store = new Store
        {
            Found = Grant(expires: Now),
            RejectFailure = new InvalidOperationException("down"),
        };

        Assert.Null(
            await Access(store, onError: (operation, _) =>
                    reported.Add(operation)
                )
                .TryUseAsync(
                    Subject,
                    Secret,
                    Allow("office"),
                    Offered,
                    Epoch,
                    false,
                    MaximumAge,
                    default
                )
        );

        Assert.Equal(["remembered_rejected"], reported);
        Assert.Contains(
            ("tasselli.access.audit.errors", "operation=remembered_rejected"),
            metrics.Seen
        );
    }

    [Fact]
    public async Task AGrantRevokedBetweenTheFindAndTheUseIsNotUsedAndNotCounted()
    {
        using var metrics = new AccessMetrics();
        var store = new Store { Found = Grant(), UsedAnswer = false };

        Assert.Null(await UseAsync(store));

        Assert.Empty(store.Rejections);
        Assert.Empty(metrics.Seen);
    }

    [Fact]
    public async Task AStoreThatFailsAtTheUseLeavesTheSecondFactor()
    {
        using var metrics = new AccessMetrics();
        var store = new Store
        {
            Found = Grant(),
            UsedFailure = new InvalidOperationException("down"),
        };

        Assert.Null(await UseAsync(store));

        Assert.Empty(metrics.Seen);
    }

    [Fact]
    public async Task ACancelledUseIsNotSwallowed()
    {
        var store = new Store
        {
            Found = Grant(),
            UsedFailure = new OperationCanceledException(),
        };

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            UseAsync(store)
        );
    }

    [Fact]
    public async Task AStoreThatFailsAtTheFindLeavesTheSecondFactor()
    {
        var store = new Store
        {
            Found = Grant(),
            FindFailure = new InvalidOperationException("down"),
        };

        Assert.Null(await UseAsync(store));
        Assert.Equal(0, store.Used);
    }

    [Fact]
    public async Task ACancelledFindIsNotSwallowed()
    {
        var store = new Store
        {
            Found = Grant(),
            FindFailure = new OperationCanceledException(),
        };

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            UseAsync(store)
        );
    }

    [Fact]
    public async Task ASubjectWhoseRolesCannotBeReadIsExcludedWhenRolesAreExcluded()
    {
        RememberedFactorAccess excluding = Access(
            new Store(),
            excluded: ["admin"]
        );
        RememberedFactorAccess open = Access(new Store());

        Assert.True(await excluding.ExcludedAsync(Subject, default));
        Assert.False(await open.ExcludedAsync(Subject, default));
        // And no grant is issued to it.
        var store = new Store();
        Assert.Null(
            await Access(store, excluded: ["admin"])
                .IssueAsync(
                    Subject,
                    Epoch,
                    State("office"),
                    StrongAuthenticationMethods.Totp,
                    Now,
                    default
                )
        );
        Assert.Empty(store.Issues);
    }

    [Fact]
    public void TheOutsideSignalNeedsAWriterAndSurvivesABrokenOne()
    {
        RememberedFactorAccess.SignalOutside(
            null,
            new ManualTime(Now),
            Subject
        );
        RememberedFactorAccess.SignalOutside(
            new ThrowingWriter(),
            new ManualTime(Now),
            Subject
        );
    }

    private static Task<RememberedFactorGrant?> UseAsync(Store store) =>
        Access(store)
            .TryUseAsync(
                Subject,
                Secret,
                Allow("office"),
                Offered,
                Epoch,
                false,
                MaximumAge,
                default
            );

    private static LoginAccessState State(string? relaxationZone) =>
        new(
            (int)AccessOutcome.Allow,
            null,
            null,
            relaxationZone,
            relaxationZone
        );

    private static LoginAccessState Allow(string zone) => State(zone);

    private static AccessPolicySnapshot Snapshot() =>
        AccessPolicySnapshot.Create(
            [Zone("office", "198.51.100.0/24"), Zone("branch", "192.0.2.0/24")],
            [],
            [],
            null,
            Options(),
            relaxationZones: ["office"]
        );

    private static RememberedFactorGrant Grant(
        DateTimeOffset? expires = null,
        DateTimeOffset? verified = null
    ) =>
        new(
            Guid.NewGuid(),
            Subject,
            "office",
            Snapshot().RelaxationZoneFingerprint("office"),
            StrongAuthenticationMethods.Totp,
            verified ?? Now.AddHours(-1),
            expires ?? Now.AddDays(1),
            Epoch.SecurityVersion,
            Epoch.CredentialVersion,
            Now.AddHours(-1)
        );

    private static RememberedFactorAccess Access(
        Store store,
        string address = Office,
        bool anyNetwork = false,
        string[]? excluded = null,
        ISecuritySignalWriter? signals = null,
        Action<string, Exception>? onError = null
    )
    {
        AccessPolicySnapshot snapshot = Snapshot();
        var clock = new ManualTime(Now);
        var login = new LoginAccess(
            new Context(IPAddress.Parse(address)),
            new AccessPolicyEvaluator(snapshot),
            null,
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>(),
            "authority",
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            StrongAuthenticationMethods.Totp
                | StrongAuthenticationMethods.Passkey,
            clock,
            signals,
            snapshot: snapshot
        );
        return new RememberedFactorAccess(
            login,
            new RememberedFactorSettings(
                TimeSpan.FromDays(7),
                excluded is null ? [] : [.. excluded],
                10,
                anyNetwork
            ),
            store,
            null,
            clock,
            signals,
            onError
        );
    }

    private sealed class Context(IPAddress address) : IAccessRequestContext
    {
        public bool IsAvailable => true;

        public IPAddress? Address { get; } = address;

        public AccessPoint Point => AccessPoint.Login;

        public ValueTask<PreSessionResult> PreSessionAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class ThrowingWriter : ISecuritySignalWriter
    {
        public bool TryWrite(SecuritySignal signal) =>
            throw new InvalidOperationException("writer");
    }

    // Keeps what it is asked and fails or answers as told.
    private sealed class Store : IRememberedFactorStore
    {
        public List<RememberedFactorIssue> Issues { get; } = [];

        public List<RememberedFactorRejection> Rejections { get; } = [];

        public int Used { get; private set; }

        public RememberedFactorGrant? Found { get; init; }

        public Exception? IssueFailure { get; init; }

        public Exception? FindFailure { get; init; }

        public Exception? UsedFailure { get; init; }

        public Exception? RejectFailure { get; init; }

        public bool UsedAnswer { get; init; } = true;

        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            if (IssueFailure is not null)
            {
                throw IssueFailure;
            }
            Issues.Add(issue);
            return Task.FromResult(
                new RememberedFactorGrant(
                    Guid.NewGuid(),
                    issue.Subject,
                    issue.ZoneId,
                    issue.ZoneFingerprint,
                    issue.Method,
                    issue.FactorVerifiedAt,
                    issue.ExpiresAt,
                    issue.SecurityVersion,
                    issue.CredentialVersion,
                    now
                )
            );
        }

        public Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        ) =>
            FindFailure is not null
                ? throw FindFailure
                : Task.FromResult(
                    secretHash == RememberedFactorAccess.Hash(Secret)
                        ? Found
                        : null
                );

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            if (UsedFailure is not null)
            {
                throw UsedFailure;
            }
            if (UsedAnswer)
            {
                Used++;
            }
            return Task.FromResult(UsedAnswer);
        }

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        )
        {
            if (RejectFailure is not null)
            {
                throw RejectFailure;
            }
            Rejections.Add(reason);
            return Task.CompletedTask;
        }

        public Task<bool> RevokeAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> RevokeAllAsync(
            AuthenticationSubject subject,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<int> PurgeAsync(
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();
    }
}
