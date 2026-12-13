using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0002, Weaker: longer step-up inside a zone: the options, every bound
// and start failure, and the zone set the snapshot keeps apart from the
// remembered factor's.
public sealed class ZoneStepUpOptionsTests
{
    private const string ZoneFailure =
        "The access policy is invalid (Authentication.InvalidNetworkZone)";

    private const string AgeFailure =
        "ZoneStepUp.MaximumAge must be longer than StepUpMaximumAge and at most 1 day.";

    private static readonly NetworkZone Office = new(
        "office",
        "Office",
        ["198.51.100.0/24"]
    );

    private static readonly NetworkZone Branch = new(
        "branch",
        "Branch",
        ["203.0.113.0/24"]
    );

    [Theory]
    [InlineData("ack", "ZoneStepUp needs AcknowledgeWeakerStepUp = true")]
    [InlineData(
        "no-zones",
        "ZoneStepUp.Zones needs at least one host zone id."
    )]
    [InlineData(
        "default-zones",
        "ZoneStepUp.Zones needs at least one host zone id."
    )]
    [InlineData("age-zero", AgeFailure)]
    [InlineData("age-negative", AgeFailure)]
    [InlineData("age-equal-to-step-up", AgeFailure)]
    [InlineData("age-below-step-up", AgeFailure)]
    [InlineData("age-one-tick-over-a-day", AgeFailure)]
    [InlineData("age-week", AgeFailure)]
    public async Task AnInvalidOptionFailsAtStartWithItsOwnMessage(
        string change,
        string message
    )
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options => Apply(change, options))
        );

        // One option, one failure: the others do not pile on.
        string only = Assert.Single(failure.Failures);
        Assert.Contains(message, only, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TheBoundsOfTheAgeAreInclusiveOfADayAndExclusiveOfTheStepUpAge()
    {
        // The default StepUpMaximumAge is ten minutes: a tick more starts.
        await using var one = new AccessGateHost();
        await one.StartAsync(
            Configure(options =>
                options.MaximumAge =
                    TimeSpan.FromMinutes(10) + TimeSpan.FromTicks(1)
            ),
            validateScopes: true
        );
        await using var day = new AccessGateHost();
        await day.StartAsync(
            Configure(options => options.MaximumAge = TimeSpan.FromDays(1)),
            validateScopes: true
        );
        await using var defaults = new AccessGateHost();
        await defaults.StartAsync(Configure(), validateScopes: true);
    }

    [Fact]
    public async Task TheAgeIsComparedWithTheConfiguredStepUpAgeNotItsDefault()
    {
        static void StepUp(IServiceCollection services) =>
            services.Configure<TasselliIdentityOptions>(options =>
                options.StepUpMaximumAge = TimeSpan.FromMinutes(90)
            );

        OptionsValidationException failure = await FailureAsync(
            Configure(options => options.MaximumAge = TimeSpan.FromHours(1)),
            StepUp
        );
        Assert.Equal(AgeFailure, Assert.Single(failure.Failures));

        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(options => options.MaximumAge = TimeSpan.FromHours(2)),
            StepUp,
            validateScopes: true
        );
    }

    [Theory]
    [InlineData("elsewhere")]
    [InlineData("t:acme:office")]
    [InlineData("b:office")]
    [InlineData("Office")]
    [InlineData("")]
    public async Task AnUnknownOrTenantZoneFailsAtStart(string zone)
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options => options.Zones = [zone])
        );

        Assert.Contains(
            ZoneFailure,
            Assert.Single(failure.Failures),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARepeatedZoneAndOneMissingFromTheHostZonesFailAtStart()
    {
        OptionsValidationException repeated = await FailureAsync(
            Configure(options => options.Zones = ["office", "office"])
        );
        OptionsValidationException missing = await FailureAsync(
            Configure(
                options => options.Zones = ["branch"],
                options => options.HostZones = [Office]
            )
        );

        Assert.Contains(
            ZoneFailure,
            repeated.Message,
            StringComparison.Ordinal
        );
        Assert.Contains(ZoneFailure, missing.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EveryFailureIsReportedTogether()
    {
        OptionsValidationException failure = await FailureAsync(
            Configure(options =>
            {
                options.AcknowledgeWeakerStepUp = false;
                options.Zones = [];
                options.MaximumAge = TimeSpan.Zero;
            })
        );

        Assert.Equal(3, failure.Failures.Count());
    }

    [Fact]
    public async Task ItNeedsNeitherAStoreNorTheRememberedFactor()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(Configure(), validateScopes: true);

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.True(snapshot.RelaxationZones.IsEmpty);
        Assert.Equal(["office"], [.. snapshot.StepUpZones]);
    }

    [Fact]
    public async Task TheStepUpZonesAreKeptApartFromTheRememberedFactorZones()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(
                options => options.Zones = ["branch"],
                options =>
                    options.RememberedFactor = new RememberedFactorOptions
                    {
                        AcknowledgeWeakerLogin = true,
                        Zones = ["office"],
                    }
            ),
            services =>
                services.AddScoped<IRememberedFactorStore, NoRememberedStore>(),
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        var inOffice = IPAddress.Parse("198.51.100.9");
        var inBranch = IPAddress.Parse("203.0.113.9");
        Assert.Equal(["office"], [.. snapshot.RelaxationZones]);
        Assert.Equal(["branch"], [.. snapshot.StepUpZones]);
        Assert.Equal("office", snapshot.RelaxationZoneOf(inOffice));
        Assert.Null(snapshot.RelaxationZoneOf(inBranch));
        Assert.Equal("branch", snapshot.StepUpZoneOf(inBranch));
        Assert.Null(snapshot.StepUpZoneOf(inOffice));
        Assert.True(snapshot.StepUpZoneContains("branch", inBranch));
        Assert.False(snapshot.StepUpZoneContains("branch", inOffice));
        // A zone listed for the other relaxation is no step-up zone.
        Assert.False(snapshot.StepUpZoneContains("office", inOffice));
    }

    [Fact]
    public async Task TheFirstListedZoneThatHoldsTheAddressWinsNotTheFirstHostZone()
    {
        NetworkZone wide = new("wide", "Wide", ["198.51.100.0/24"]);
        NetworkZone narrow = new("narrow", "Narrow", ["198.51.100.0/25"]);
        await using var host = new AccessGateHost();
        await host.StartAsync(
            Configure(
                options => options.Zones = ["narrow"],
                options => options.HostZones = [wide, narrow]
            ),
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.Equal(
            "narrow",
            snapshot.StepUpZoneOf(IPAddress.Parse("198.51.100.9"))
        );
        Assert.Null(snapshot.StepUpZoneOf(IPAddress.Parse("198.51.100.200")));
        Assert.False(snapshot.StepUpZoneContains("narrow", null));
    }

    [Fact]
    public async Task WithTheOptionOffTheSnapshotHoldsNoStepUpZone()
    {
        await using var host = new AccessGateHost();
        await host.StartAsync(
            AccessGateHost.Socket(options => options.HostZones = [Office]),
            validateScopes: true
        );

        AccessPolicySnapshot snapshot =
            host.Services.GetRequiredService<AccessPolicySnapshot>();
        Assert.True(snapshot.StepUpZones.IsEmpty);
        Assert.Null(snapshot.StepUpZoneOf(IPAddress.Parse("198.51.100.9")));
    }

    private static Action<TasselliAccessOptions> Configure(
        Action<ZoneStepUpOptions>? zoneStepUp = null,
        Action<TasselliAccessOptions>? more = null
    ) =>
        AccessGateHost.Socket(options =>
        {
            options.HostZones = [Office, Branch];
            options.ZoneStepUp = new ZoneStepUpOptions
            {
                AcknowledgeWeakerStepUp = true,
                Zones = ["office"],
                MaximumAge = TimeSpan.FromHours(1),
            };
            zoneStepUp?.Invoke(options.ZoneStepUp);
            more?.Invoke(options);
        });

    private static async Task<OptionsValidationException> FailureAsync(
        Action<TasselliAccessOptions> configure,
        Action<IServiceCollection>? services = null
    )
    {
        await using var host = new AccessGateHost();
        return await Assert.ThrowsAsync<OptionsValidationException>(() =>
            host.StartAsync(configure, services, validateScopes: true)
        );
    }

    private static void Apply(string change, ZoneStepUpOptions options)
    {
        switch (change)
        {
            case "ack":
                options.AcknowledgeWeakerStepUp = false;
                break;
            case "no-zones":
                options.Zones = [];
                break;
            case "default-zones":
                options.Zones = default;
                break;
            case "age-zero":
                options.MaximumAge = TimeSpan.Zero;
                break;
            case "age-negative":
                options.MaximumAge = TimeSpan.FromHours(-1);
                break;
            case "age-equal-to-step-up":
                options.MaximumAge = TimeSpan.FromMinutes(10);
                break;
            case "age-below-step-up":
                options.MaximumAge = TimeSpan.FromMinutes(5);
                break;
            case "age-one-tick-over-a-day":
                options.MaximumAge =
                    TimeSpan.FromDays(1) + TimeSpan.FromTicks(1);
                break;
            case "age-week":
                options.MaximumAge = TimeSpan.FromDays(7);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(change));
        }
    }

    private sealed class NoRememberedStore : IRememberedFactorStore
    {
        public Task<RememberedFactorGrant> IssueAsync(
            RememberedFactorIssue issue,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindAsync(
            string secretHash,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<RememberedFactorGrant?> FindByIdAsync(
            Guid id,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task<bool> RecordUsedAsync(
            RememberedFactorGrant grant,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

        public Task RecordRejectedAsync(
            RememberedFactorGrant grant,
            RememberedFactorRejection reason,
            DateTimeOffset now,
            CancellationToken cancellationToken = default
        ) => throw new NotSupportedException();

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
