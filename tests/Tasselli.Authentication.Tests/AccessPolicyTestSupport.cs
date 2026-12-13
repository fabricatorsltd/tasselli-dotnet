using System.Collections.Immutable;
using System.Net;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;

namespace Tasselli.Integrations.Tests;

internal static class AccessPolicyTestSupport
{
    public static readonly AuthenticationSubject Subject = new(
        "authority",
        Guid.Parse("11111111-1111-1111-1111-111111111111")
    );

    public static readonly AuthenticationSubject Staff = new(
        "authority",
        Guid.Parse("22222222-2222-2222-2222-222222222222")
    );

    public static readonly DateTimeOffset Now = new(
        2026,
        12,
        12,
        10,
        0,
        0,
        TimeSpan.Zero
    );

    public static AccessValidationOptions Options() => new();

    public static NetworkZone Zone(
        string id,
        string network,
        bool referable = false
    ) => new(id, id, [network]) { TenantReferable = referable };

    public static TenantNetworkZone TenantZone(
        string id,
        string network,
        bool deny = false
    ) => new(Zone(id, network), deny);

    public static AccessRule Rule(
        string id,
        AccessOutcome outcome,
        AccessPoint points = AccessPoint.Login,
        ZoneCondition zone = ZoneCondition.Any,
        string? zoneId = null,
        TimeSpan? age = null,
        string[]? subjectRoles = null,
        string[]? tenantRoles = null,
        LoginMethods methods = LoginMethods.None
    ) =>
        new(id, points, outcome)
        {
            Zone = zone,
            ZoneId = zoneId,
            StepUpMaximumAge = age,
            SubjectRoles = subjectRoles is null ? [] : [.. subjectRoles],
            TenantRoles = tenantRoles is null ? [] : [.. tenantRoles],
            Methods = methods,
        };

    public static AccessPolicySnapshot Snapshot(
        NetworkZone[]? zones = null,
        AccessRule[]? rules = null,
        StandingBlock[]? standing = null,
        CountryConditions? countries = null,
        AccessValidationOptions? options = null
    ) =>
        AccessPolicySnapshot.Create(
            zones is null ? [] : [.. zones],
            rules is null ? [] : [.. rules],
            standing is null ? [] : [.. standing],
            countries,
            options ?? Options()
        );

    public static AccessRequest Request(
        AccessPoint point,
        string? address,
        string[]? roles = null,
        bool subject = true,
        LoginMethods method = LoginMethods.None
    ) =>
        new(
            point,
            subject ? Subject : null,
            address is null ? null : IPAddress.Parse(address),
            method,
            roles is null ? [] : [.. roles]
        );

    public static StrongAuthenticationException Fails(Action action)
    {
        StrongAuthenticationException error =
            Assert.Throws<StrongAuthenticationException>(action);
        return error;
    }

    public static CountryConditions Countries(
        string[]? deny = null,
        string[]? allowOnly = null
    ) =>
        new(
            deny is null ? [] : [.. deny],
            allowOnly is null ? [] : [.. allowOnly]
        );

    public sealed class FixedClock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Current { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Current;
    }

    public sealed class FakeResolver(
        Func<IPAddress, ValueTask<string?>> resolve
    ) : ICountryResolver
    {
        public int Calls { get; private set; }

        public ValueTask<string?> ResolveAsync(
            IPAddress address,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            return resolve(address);
        }
    }

    public sealed class FakeTenants(
        Dictionary<string, AccessTenantSnapshot?> snapshots
    ) : IAccessTenantSnapshots
    {
        public ValueTask<AccessTenantSnapshot?> GetAsync(
            string tenantId,
            CancellationToken cancellationToken
        ) => ValueTask.FromResult(snapshots.GetValueOrDefault(tenantId));
    }
}
