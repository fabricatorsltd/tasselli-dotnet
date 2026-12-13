using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The small pieces of the RFC 0002 relaxations that no flow test pins on its
// own: the stored fingerprint encoding, the tenant opt-in reading, the
// relaxation zones of a login point, the redacted ToStrings and the
// registrations.
public sealed class RelaxationSurvivorTests
{
    private const string Office = "198.51.100.10";

    [Fact]
    public void TheFingerprintIsTheHashOfTheCanonicalSortedRanges()
    {
        // Stored with every grant: a change of this encoding voids them all.
        // Two ranges share a start, one starts later, one is IPv6.
        string expected =
            "4:a000000-a00ffff\n"
            + "4:a000000-affffff\n"
            + "4:c0a80000-c0a8ffff\n"
            + "6:20010db8000000000000000000000000-20010db8ffffffffffffffffffffffff\n";

        string fingerprint = AccessNetworkSet
            .Create([
                "2001:db8::/32",
                "192.168.0.0/16",
                "10.0.0.0/8",
                "10.0.0.0/16",
                "10.0.0.0/8",
            ])
            .Fingerprint();

        Assert.Equal(
            Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(expected))
            ),
            fingerprint
        );
    }

    [Fact]
    public void AnUnknownRelaxationOrResultIsCountedAsUnknown()
    {
        using var metrics = new AccessMetrics();

        AccessTelemetry.Relaxation((AccessRelaxation)99, (RelaxationResult)99);

        Assert.Equal(
            (
                "tasselli.access.relaxations",
                "relaxation=unknown,result=unknown"
            ),
            Assert.Single(metrics.Seen)
        );
    }

    [Fact]
    public async Task ATenantAppliesOnlyWhenTheHostAllowsAndTheTenantReadsAndOptedIn()
    {
        AccessPolicySnapshot allowing = Host(allow: true);
        AccessPolicySnapshot refusing = Host(allow: false);
        var tenants = new FakeTenants(
            new() { ["acme"] = Tenant("acme", allowing, accept: true) }
        );

        Assert.True(
            await new RelaxedAssurance(tenants, allowing).AppliesAsync(
                "acme",
                default
            )
        );
        // The port is public: a snapshot that says it applies is not enough
        // when this host does not allow tenant relaxation.
        Assert.False(
            await new RelaxedAssurance(tenants, refusing).AppliesAsync(
                "acme",
                default
            )
        );
        Assert.False(
            await new RelaxedAssurance(tenants, null).AppliesAsync(
                "acme",
                default
            )
        );
        Assert.False(
            await new RelaxedAssurance(null, allowing).AppliesAsync(
                "acme",
                default
            )
        );
    }

    [Fact]
    public async Task ATenantThatCannotBeReadDidNotOptIn()
    {
        AccessPolicySnapshot allowing = Host(allow: true);

        Assert.False(
            await new RelaxedAssurance(
                new ThrowingTenants(new InvalidOperationException("down")),
                allowing
            ).AppliesAsync("acme", default)
        );
        Assert.False(
            await new RelaxedAssurance(
                new FakeTenants(new() { ["acme"] = null }),
                allowing
            ).AppliesAsync("acme", default)
        );
        // A cancelled request is not an answer.
        await Assert.ThrowsAsync<OperationCanceledException>(async () =>
            await new RelaxedAssurance(
                new ThrowingTenants(new OperationCanceledException()),
                allowing
            ).AppliesAsync("acme", default)
        );
    }

    [Fact]
    public async Task TheRelaxationZonesAreReadOnlyOverTheBuiltInEvaluatorOfALoginPoint()
    {
        AccessPolicySnapshot snapshot = Zoned();
        LoginAccess own = Login(
            AccessPoint.Login,
            new AccessPolicyEvaluator(snapshot),
            snapshot
        );
        LoginAccess custom = Login(
            AccessPoint.Login,
            new AllowEvaluator(),
            snapshot
        );
        LoginAccess otherPoint = Login(
            AccessPoint.Anonymous,
            new AccessPolicyEvaluator(snapshot),
            snapshot
        );

        Assert.Same(snapshot, own.RelaxationSnapshot);
        LoginAccessResult ours = (
            await own.JudgeAsync(Subject, LoginMethods.Password, default)
        )!;
        Assert.Equal("office", ours.RelaxationZoneId);
        Assert.Equal("office", ours.StepUpZoneId);

        // A host's own evaluator knows no zone, whatever the snapshot holds.
        Assert.Null(custom.RelaxationSnapshot);
        LoginAccessResult theirs = (
            await custom.JudgeAsync(Subject, LoginMethods.Password, default)
        )!;
        Assert.Null(theirs.RelaxationZoneId);
        Assert.Null(theirs.StepUpZoneId);

        // Nor does a route that is not the Login point.
        Assert.False(otherPoint.Active);
        Assert.Null(otherPoint.RelaxationSnapshot);
    }

    [Fact]
    public void TheDeviceSecretsAndTheirHashesAreNeverPrinted()
    {
        var issue = new RememberedFactorIssue(
            Subject,
            "secret-hash",
            "office",
            "fingerprint",
            StrongAuthenticationMethods.Totp,
            Now,
            Now.AddDays(7),
            1,
            2,
            10
        );

        Assert.Equal(
            $"RememberedFactorIssue {{ Subject = {Subject}, ZoneId = office }}",
            issue.ToString()
        );
        Assert.Equal(
            "[remembered factor token]",
            new RememberedFactorToken("secret", Now).ToString()
        );
        Assert.Equal(
            "[remembered factor]",
            new RememberedFactorIssued("secret", Now).ToString()
        );
        Assert.Equal(
            "[login start]",
            new LoginStart(
                new SessionClient(SessionProfile.Browser, "browser", "binding"),
                "request"
            )
            {
                RememberedFactor = "secret",
            }.ToString()
        );
        Assert.Equal(
            "[login step]",
            new LoginStep(LoginStepStatus.SignedIn, Subject)
            {
                RememberedFactor = new("secret", Now),
            }.ToString()
        );
    }

    [Fact]
    public void TheIdentityPolicyRegistersTheRelaxedAssuranceAndTheActorScope()
    {
        var services = new ServiceCollection();
        services.AddTasselliIdentityPolicy(_ => { });
        using ServiceProvider provider = services.BuildServiceProvider();
        using IServiceScope scope = provider.CreateScope();

        Assert.NotNull(scope.ServiceProvider.GetService<RelaxedAssurance>());
        Assert.NotNull(
            scope.ServiceProvider.GetService<AuthenticationActorScope>()
        );
    }

    private static AccessPolicySnapshot Host(bool allow) =>
        AccessPolicySnapshot.Create(
            [],
            [],
            [],
            null,
            new AccessValidationOptions(),
            allowTenantRelaxation: allow
        );

    private static AccessTenantSnapshot Tenant(
        string id,
        AccessPolicySnapshot host,
        bool accept
    ) =>
        AccessTenantSnapshot.Create(
            id,
            new AccessTenantPolicy([], [], null, accept),
            host
        );

    private static AccessPolicySnapshot Zoned() =>
        AccessPolicySnapshot.Create(
            [Zone("office", "198.51.100.0/24")],
            [],
            [],
            null,
            new AccessValidationOptions(),
            relaxationZones: ["office"],
            stepUpZones: ["office"]
        );

    private static LoginAccess Login(
        AccessPoint point,
        IAccessPolicyEvaluator evaluator,
        AccessPolicySnapshot snapshot
    ) =>
        new(
            new Context(point),
            evaluator,
            null,
            DispatchProxy.Create<IStrongAuthenticationStore, NoStore>(),
            "authority",
            StrongAuthenticationMethods.Totp,
            StrongAuthenticationMethods.Totp,
            new ManualTime(Now),
            null,
            snapshot: snapshot
        );

    private sealed class Context(AccessPoint point) : IAccessRequestContext
    {
        public bool IsAvailable => true;

        public IPAddress? Address { get; } = IPAddress.Parse(Office);

        public AccessPoint Point { get; } = point;

        public ValueTask<PreSessionResult> PreSessionAsync(
            CancellationToken cancellationToken
        ) => throw new NotSupportedException();
    }

    private sealed class AllowEvaluator : IAccessPolicyEvaluator
    {
        public ValueTask<AccessDecision> EvaluateAsync(
            AccessRequest request,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(AccessDecision.Allowed);
    }

    private sealed class ThrowingTenants(Exception error)
        : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => throw error;
    }
}
