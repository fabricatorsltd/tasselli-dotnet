using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Net.Http.Json;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Credentials;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Detection;
using Tasselli.Detection.AspNetCore;
using Tasselli.Detection.AspNetCore.Drill;
using Tasselli.Detection.Decoys;
using Tasselli.Detection.Drill;
using Tasselli.Detection.EntityFrameworkCore;
using Tasselli.Detection.Registry;

namespace Tasselli.Integrations.Tests;

// The security drill (design 9): the environment gate at registration, map
// time and run time, the request-bound token with its replay memory, a full
// run through the route twice in a row, and what a run leaves behind.
public sealed class SecurityDrillTests
{
    private static readonly ImmutableArray<byte> Key = DetectionTestTime.Key(
        90
    );

    // The gate.

    [Theory]
    [InlineData("Development", true, true, new string[0])]
    [InlineData("development", true, true, new string[0])]
    [InlineData("Staging", true, true, new[] { "Staging" })]
    [InlineData("staging", true, true, new[] { "Staging" })]
    [InlineData("Staging", true, false, new string[0])]
    [InlineData("Staging", true, false, new[] { "Test" })]
    [InlineData("Production", true, false, new string[0])]
    [InlineData("production", true, false, new string[0])]
    [InlineData(" Production ", true, false, new string[0])]
    [InlineData("", true, false, new string[0])]
    [InlineData("Development", false, false, new string[0])]
    public void TheGateOpensOnlyForDevelopmentOrAListedEnvironment(
        string environment,
        bool enabled,
        bool open,
        string[] allowed
    )
    {
        var options = new DrillOptions
        {
            Enabled = enabled,
            Key = Key,
            AllowedEnvironments = [.. allowed],
        };

        Assert.Equal(open, DrillGate.IsOpen(options, environment));
    }

    [Fact]
    public void AGateWithoutAnEnvironmentListOpensOnlyForDevelopment()
    {
        var options = new DrillOptions
        {
            Enabled = true,
            Key = Key,
            AllowedEnvironments = default,
        };

        Assert.False(DrillGate.IsOpen(options, "Staging"));
        Assert.True(DrillGate.IsOpen(options, "Development"));
    }

    [Fact]
    public void ProductionNeverOpensTheGateWhateverTheOptionsHold()
    {
        // A list that holds Production is refused by validation; the gate
        // still refuses it if a value got past, for any spelling.
        foreach (
            string spelling in new[]
            {
                "Production",
                "PRODUCTION",
                " production",
            }
        )
        {
            var options = new DrillOptions
            {
                Enabled = true,
                Key = Key,
                AllowedEnvironments = [spelling],
            };

            Assert.NotNull(DrillGate.Check(options));
            Assert.False(DrillGate.IsOpen(options, "Production"));
        }
    }

    [Fact]
    public void OptionsAreCheckedForTheKeyTheListAndTheTimeout()
    {
        Assert.Null(
            DrillGate.Check(new DrillOptions { Enabled = true, Key = Key })
        );
        Assert.Null(DrillGate.Check(new DrillOptions()));
        Assert.Equal(
            DetectionErrors.KeyMissing,
            DrillGate.Check(
                new DrillOptions { Enabled = true, Key = Key[..31] }
            )
        );
        Assert.NotNull(
            DrillGate.Check(new DrillOptions { AllowedEnvironments = [" "] })
        );
        Assert.NotNull(
            DrillGate.Check(
                new DrillOptions { DeliveryTimeout = TimeSpan.Zero }
            )
        );
    }

    [Fact]
    public void AnEnvironmentNameAndATimeoutAtTheirBoundsAreAccepted()
    {
        Assert.Null(
            DrillGate.Check(
                new DrillOptions { AllowedEnvironments = [new('s', 64)] }
            )
        );
        Assert.NotNull(
            DrillGate.Check(
                new DrillOptions { AllowedEnvironments = [new('s', 65)] }
            )
        );
        Assert.Null(
            DrillGate.Check(
                new DrillOptions { DeliveryTimeout = TimeSpan.FromSeconds(1) }
            )
        );
        Assert.NotNull(
            DrillGate.Check(
                new DrillOptions
                {
                    DeliveryTimeout =
                        TimeSpan.FromSeconds(1) - TimeSpan.FromTicks(1),
                }
            )
        );
        Assert.Null(
            DrillGate.Check(
                new DrillOptions { DeliveryTimeout = TimeSpan.FromMinutes(10) }
            )
        );
        Assert.NotNull(
            DrillGate.Check(
                new DrillOptions
                {
                    DeliveryTimeout =
                        TimeSpan.FromMinutes(10) + TimeSpan.FromTicks(1),
                }
            )
        );
    }

    [Fact]
    public void TheEnvironmentRegisteredFirstIsRead()
    {
        var services = new ServiceCollection();
        services.AddSingleton<IHostEnvironment>(new FakeEnvironment("Staging"));

        Assert.Equal("Staging", DrillGate.EnvironmentName(services));
    }

    [Fact]
    public void RegistrationRefusesProductionInTheListWhateverTheEnvironment()
    {
        var services = new ServiceCollection();

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddTasselliSecurityDrill(options =>
                {
                    options.Enabled = true;
                    options.Key = Key;
                    options.AllowedEnvironments = ["Production"];
                })
            );

        Assert.Contains("Production", error.Message);
        Assert.Empty(services);
    }

    [Fact]
    public void RegistrationRefusesASecondDrill()
    {
        var services = new ServiceCollection();
        services.AddSingleton<ISecuritySignalWriter>(
            new RecordingSignalWriter()
        );
        services.AddTasselliSecurityDrill(options =>
        {
            options.Enabled = true;
            options.Key = Key;
        });

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                services.AddTasselliSecurityDrill(options =>
                {
                    options.Enabled = true;
                    options.Key = Key;
                })
            );

        Assert.Equal(
            "AddTasselliSecurityDrill is already registered.",
            error.Message
        );
        Assert.Single(services, item =>
            item.ServiceType == typeof(ISecurityDrill)
        );
    }

    [Theory]
    [InlineData("Production", true)]
    [InlineData("Staging", true)]
    [InlineData("Development", false)]
    public async Task MappingTheRouteThrowsOutsideTheGate(
        string environment,
        bool enabled
    )
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync(
            environment,
            drill: options => options.Enabled = enabled,
            map: false
        );

        InvalidOperationException error =
            Assert.Throws<InvalidOperationException>(() =>
                host.App.MapTasselliSecurityDrill()
            );

        Assert.Equal(DetectionErrors.DrillRefused, error.Message);
        // Nothing of the drill is registered, so nothing can run.
        Assert.Null(host.App.Services.GetService<ISecurityDrill>());
        Assert.Null(host.App.Services.GetService<DrillReplayMemory>());
    }

    // The generated route code would read a missing service from the request
    // body, so mapping the route refuses it.
    [Theory]
    [InlineData(typeof(ISecurityDrill))]
    [InlineData(typeof(DrillLoopback))]
    public async Task MappingTheRouteRefusesAMissingHandlerService(Type service)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(
            new WebApplicationOptions { EnvironmentName = "Development" }
        );
        builder.WebHost.UseTestServer();
        builder.Host.UseDefaultServiceProvider(options =>
            options.ValidateOnBuild = false
        );
        builder.Services.AddSingleton<ISecuritySignalWriter>(
            new UnusedWriter()
        );
        builder.Services.AddTasselliSecurityDrill(options =>
        {
            options.Enabled = true;
            options.Key = Key;
        });
        builder.Services.RemoveAll(service);
        await using WebApplication app = builder.Build();

        Assert.Equal(
            "MapTasselliSecurityDrill requires AddTasselliSecurityDrill.",
            Assert
                .Throws<InvalidOperationException>(() =>
                    app.MapTasselliSecurityDrill()
                )
                .Message
        );
    }

    [Fact]
    public async Task MappingTheRouteWorksInDevelopmentAndInAListedEnvironment()
    {
        await using (
            DrillWebHost development = await DrillWebHost.StartAsync(
                "Development"
            )
        )
        {
            Assert.NotNull(
                development.App.Services.GetService<ISecurityDrill>()
            );
        }
        await using DrillWebHost staging = await DrillWebHost.StartAsync(
            "Staging",
            drill: options => options.AllowedEnvironments = ["Staging"]
        );
        Assert.NotNull(staging.App.Services.GetService<ISecurityDrill>());
    }

    [Fact]
    public async Task ARunRefusesWhenTheGateIsClosedAtRunTime()
    {
        var options = new DrillOptions { Enabled = true, Key = Key };
        var environment = new FakeEnvironment("Production");
        var gate = new DrillGateState(
            Microsoft.Extensions.Options.Options.Create(options),
            environment
        );
        await using ServiceProvider provider =
            new ServiceCollection().BuildServiceProvider();
        using var drill = new SecurityDrill(
            provider,
            Microsoft.Extensions.Options.Options.Create(options),
            gate,
            new DrillNetwork(TimeProvider.System),
            TimeProvider.System,
            Microsoft
                .Extensions
                .Logging
                .Abstractions
                .NullLogger<SecurityDrill>
                .Instance
        );
        using var client = new HttpClient();

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                drill.RunAsync(
                    new DrillRequest(Guid.NewGuid()),
                    client,
                    default
                )
            );

        Assert.Equal(DetectionErrors.DrillRefused, error.Message);
        // The gate is read on every use: it opens with the environment.
        environment.Name = "Development";
        Assert.True(gate.IsOpen);
        environment.Name = "Production";
        Assert.False(gate.IsOpen);
    }

    // The token and its replay memory.

    [Fact]
    public void AReplayedPairIsRefusedUntilItsRetentionPasses()
    {
        TestClock clock = DetectionTestTime.Clock();
        var memory = new DrillReplayMemory(clock);
        var run = Guid.NewGuid();

        Assert.True(memory.TryUse(run, "00112233445566778899aabbccddeeff"));
        Assert.False(memory.TryUse(run, "00112233445566778899aabbccddeeff"));
        Assert.True(memory.TryUse(run, "ffeeddccbbaa99887766554433221100"));
        Assert.True(
            memory.TryUse(Guid.NewGuid(), "00112233445566778899aabbccddeeff")
        );
        // A token is valid for 5 minutes either side of its timestamp, so a
        // pair outlives the latest moment that token could verify.
        Assert.True(
            DrillReplayMemory.Retention
                > DrillTokenFormat.Window + DrillTokenFormat.Window
        );
        clock.Advance(DrillReplayMemory.Retention + TimeSpan.FromSeconds(1));
        for (int i = 0; i < 300; i++)
        {
            Assert.True(
                memory.TryUse(
                    Guid.NewGuid(),
                    "ffeeddccbbaa99887766554433221100"
                )
            );
        }
        // The three expired pairs went with the periodic prune.
        Assert.True(memory.Count < 305);
    }

    [Fact]
    public void AFullReplayMemoryRefusesUntilItsPairsExpire()
    {
        TestClock clock = DetectionTestTime.Clock();
        var memory = new DrillReplayMemory(clock);
        var run = Guid.NewGuid();
        for (int i = 0; i < DrillReplayMemory.Capacity; i++)
        {
            Assert.True(
                memory.TryUse(
                    run,
                    i.ToString("x32", CultureInfo.InvariantCulture)
                )
            );
        }

        Assert.False(
            memory.TryUse(Guid.NewGuid(), "00112233445566778899aabbccddeeff")
        );
        Assert.Equal(DrillReplayMemory.Capacity, memory.Count);
        clock.Advance(DrillReplayMemory.Retention + TimeSpan.FromSeconds(1));
        Assert.True(
            memory.TryUse(Guid.NewGuid(), "00112233445566778899aabbccddeeff")
        );
        Assert.Equal(1, memory.Count);
    }

    // The 256th call prunes; a pair whose retention ends exactly then goes.
    [Fact]
    public void APairIsPrunedOnceItsRetentionEndsExactly()
    {
        TestClock clock = DetectionTestTime.Clock();
        var memory = new DrillReplayMemory(clock);
        var run = Guid.NewGuid();
        Assert.True(memory.TryUse(run, "00112233445566778899aabbccddeeff"));
        clock.Advance(DrillReplayMemory.Retention);

        for (int i = 0; i < 255; i++)
        {
            Assert.True(
                memory.TryUse(
                    Guid.NewGuid(),
                    "ffeeddccbbaa99887766554433221100"
                )
            );
        }

        Assert.Equal(255, memory.Count);
        Assert.True(memory.TryUse(run, "00112233445566778899aabbccddeeff"));
    }

    [Fact]
    public async Task AReplayedTokenIsRefusedAndATokenIsBoundToItsRequest()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        var run = Guid.NewGuid();
        byte[] body = Body(Guid.NewGuid());
        // A body whose run id differs from the token's: the route refuses the
        // request, but the token is spent either way.
        string token = host.Token(
            "POST",
            SecurityDrillRegistration.RoutePath,
            body,
            run
        );

        using HttpResponseMessage first = await host.PostAsync(body, token);
        using HttpResponseMessage replay = await host.PostAsync(body, token);

        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);

        // Another body, another path, another method, another key, another
        // time: each is an unverifiable token and the route answers 401.
        byte[] other = Body(run);
        string forBody = host.Token(
            "POST",
            SecurityDrillRegistration.RoutePath,
            body,
            run
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, forBody)).StatusCode
        );
        string forPath = host.Token("POST", "/security/other", other, run);
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, forPath)).StatusCode
        );
        string forMethod = host.Token(
            "GET",
            SecurityDrillRegistration.RoutePath,
            other,
            run
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, forMethod)).StatusCode
        );
        string forKey = DrillTokenFormat.Create(
            DetectionTestTime.Key(1).ToArray(),
            "POST",
            SecurityDrillRegistration.RoutePath,
            other,
            run,
            DateTimeOffset.UtcNow
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, forKey)).StatusCode
        );
        string stale = DrillTokenFormat.Create(
            Key.ToArray(),
            "POST",
            SecurityDrillRegistration.RoutePath,
            other,
            run,
            DateTimeOffset.UtcNow - TimeSpan.FromMinutes(6)
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, stale)).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, null)).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (await host.PostAsync(other, "Drill not-a-token")).StatusCode
        );
        Assert.Equal(
            HttpStatusCode.Unauthorized,
            (
                await host.PostAsync(
                    other,
                    "Bearer " + token["Drill ".Length..]
                )
            ).StatusCode
        );
    }

    [Fact]
    public async Task AVerifiedTokenGivesTheRunItsOwnTestNetAddress()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        var first = Guid.NewGuid();
        var second = Guid.NewGuid();

        string a = await host.WhoAmIAsync(first);
        string again = await host.WhoAmIAsync(first);
        string b = await host.WhoAmIAsync(second);
        string none = await host.WhoAmIAsync(null);

        Assert.StartsWith("198.51.100.", a);
        Assert.Equal(a, again);
        Assert.StartsWith("198.51.100.", b);
        Assert.NotEqual(a, b);
        Assert.Equal("none", none);
        // Seen without a token, the address is the host's own.
        using var plain = new HttpRequestMessage(HttpMethod.Get, "/whoami");
        plain.Headers.TryAddWithoutValidation("Authorization", "Drill garbage");
        using HttpResponseMessage response = await host.Client.SendAsync(plain);
        Assert.Equal("none", await response.Content.ReadAsStringAsync());
    }

    // A full run.

    [Fact]
    public async Task ARunThroughTheRouteIsGreenTwiceInARowAndLeavesNothing()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        Guid[] runs = [Guid.NewGuid(), Guid.NewGuid()];

        foreach (Guid run in runs)
        {
            DrillReport report = await host.RunAsync(run);

            Assert.True(report.Passed, Describe(report));
            Assert.Equal(run, report.RunId);
            Assert.Equal(
                [
                    SecurityRules.DecoyLoginAttempt,
                    SecurityRules.DecoyLoginVerified,
                    SecurityRules.DecoyEmailLinkRequest,
                    SecurityRules.DecoyResetRequest,
                    SecurityRules.DecoyStaffReset,
                    SecurityRules.DecoyStaffImpersonation,
                    SecurityRules.DecoyCredentialPresented,
                    SecurityRules.DecoySessionRefused,
                    SecurityRules.DecoySessionProbe,
                    SecurityRules.DecoyCollision,
                    SecurityRules.HoneypotHits,
                    SecurityRules.AlertsSuppressed,
                ],
                report.Steps.Select(step => step.Rule)
            );
            Assert.Equal(
                DrillStepStatus.Passed,
                report
                    .Steps.Single(step =>
                        step.Rule == SecurityRules.DecoyCollision
                    )
                    .Status
            );
            Assert.Equal(
                DrillStepStatus.Passed,
                report
                    .Steps.Single(step =>
                        step.Rule == SecurityRules.HoneypotHits
                    )
                    .Status
            );
            DrillStepResult cap = report.Steps.Single(step =>
                step.Rule == SecurityRules.AlertsSuppressed
            );
            Assert.Equal(DrillStepStatus.Passed, cap.Status);
            // No decoys are registered on this host: every decoy step says so.
            Assert.All(
                report.Steps.Where(step =>
                    step.Rule.StartsWith("decoy.", StringComparison.Ordinal)
                    && step.Rule != SecurityRules.DecoyCollision
                ),
                step =>
                {
                    Assert.Equal(DrillStepStatus.Skipped, step.Status);
                    Assert.NotNull(step.Reason);
                }
            );

            // Every alert the sinks saw is a drill alert of this run, and
            // the cap held at the run's own limit.
            SecurityAlert[] seen =
            [
                .. host.Sink.Alerts.Where(alert => alert.DrillRunId == run),
            ];
            Assert.NotEmpty(seen);
            Assert.All(seen, alert => Assert.True(alert.Drill));
            Assert.Contains(seen, alert =>
                alert.Rule == SecurityRules.DrillCap
            );
            Assert.True(
                seen.Count(alert =>
                    alert.Rule != SecurityRules.DrillCap && !alert.Update
                ) <= host.Detection.MaxDrillAlertsPerRun
            );
            Assert.Equal(
                0,
                host.Sink.Alerts.Count(alert =>
                    alert.DrillRunId is null && alert.Drill
                )
            );
            Assert.Equal(DrillResidue.None, await host.ResidueAsync(run));
        }
        // The second run did not fold into the first's alerts.
        Assert.Equal(
            2,
            host.Sink.Alerts.Where(alert =>
                    alert.Rule == SecurityRules.HoneypotHits
                )
                .Select(alert => alert.DrillRunId)
                .Distinct()
                .Count()
        );
        // The hourly aggregate fires every second on this host; drill hits
        // never feed it, so it raises no alert and leaves no row.
        await Task.Delay(TimeSpan.FromSeconds(3));
        Assert.DoesNotContain(host.Sink.Alerts, alert =>
            alert.Rule == SecurityRules.HoneypotSummary
        );
        Assert.All(host.Sink.Alerts, alert => Assert.True(alert.Drill));
        Assert.Equal(0, (await host.ResidueAsync(null)).Rows);
    }

    [Fact]
    public async Task AFailedStepFailsTheRunAndStillCleansUp()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync(
            more: services =>
                services.AddSingleton<ISecurityAlertSink>(
                    new RefusingSink("refuser")
                )
        );
        var run = Guid.NewGuid();

        DrillReport report = await host.RunAsync(run);

        Assert.False(report.Passed);
        Assert.Contains(report.Steps, step =>
            step
                is {
                    Rule: SecurityRules.DecoyCollision,
                    Status: DrillStepStatus.Failed,
                }
        );
        Assert.Equal(DrillResidue.None, await host.ResidueAsync(run));
    }

    [Fact]
    public async Task TheJanitorDeletesStaleDrillRowsAndNothingElse()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        DrillJanitor janitor =
            host.App.Services.GetRequiredService<DrillJanitor>();
        // The hosted janitor sweeps once at start, at a time of its own; it
        // stops first so the sweep below is the only one that sees the rows.
        await janitor.StopAsync(default);
        var stale = Guid.NewGuid();
        await host.SeedAsync(stale, hoursAgo: 3);
        var fresh = Guid.NewGuid();
        await host.SeedAsync(fresh, hoursAgo: 0);
        await host.SeedAsync(null, hoursAgo: 3);

        int deleted = await janitor.SweepOnceAsync();

        Assert.Equal(3, deleted);
        Assert.Equal(DrillResidue.None, await host.ResidueAsync(stale));
        Assert.Equal(3, (await host.ResidueAsync(fresh)).Rows);
        Assert.Equal(3, (await host.ResidueAsync(null)).Rows);
    }

    [Fact]
    public async Task ASignalOutsideARunKeepsNoDrillFlagAndOneInsideGetsTheRun()
    {
        var inner = new RecordingSignalWriter();
        var writer = new DrillSignalWriter(inner);
        SecuritySignal flagged = new(
            Guid.NewGuid(),
            "x.y",
            SecuritySeverity.Low,
            DateTimeOffset.UtcNow
        )
        {
            Drill = true,
            DrillRunId = Guid.NewGuid(),
        };

        Assert.True(writer.TryWrite(flagged));
        var run = Guid.NewGuid();
        using (DrillRunScope.Begin(run))
        {
            Assert.True(
                writer.TryWrite(
                    flagged with
                    {
                        Drill = false,
                        DrillRunId = null,
                    }
                )
            );
            await Task.Yield();
            Assert.True(
                writer.TryWrite(flagged with { DrillRunId = Guid.NewGuid() })
            );
        }

        SecuritySignal[] written = [.. inner.Signals];
        Assert.False(written[0].Drill);
        Assert.Null(written[0].DrillRunId);
        Assert.All(written[1..], signal =>
        {
            Assert.True(signal.Drill);
            Assert.Equal(run, signal.DrillRunId);
        });
        Assert.Null(DrillRunScope.Current);
    }

    [Fact]
    public void ARunScopeNeedsARunId()
    {
        ArgumentException error = Assert.Throws<ArgumentException>(() =>
            DrillRunScope.Begin(Guid.Empty)
        );

        Assert.Equal("runId", error.ParamName);
        Assert.Null(DrillRunScope.Current);
    }

    // The drill with decoys, over the identity stack of the login host: the
    // decoy steps fire through the real services and their alerts reach the
    // sink.

    [Fact]
    public async Task ARunWithDecoysIsGreenTwiceAndTouchesNothingReal()
    {
        string detectionPath = Path.Combine(
            Path.GetTempPath(),
            "tasselli-drill-decoys-" + Guid.NewGuid().ToString("N") + ".db"
        );
        var factory = new DrillDecoyContextFactory(
            new DbContextOptionsBuilder<DrillDecoyContext>()
                .UseSqlite(
                    "Data Source="
                        + detectionPath
                        + ";Pooling=False;Default Timeout=30"
                )
                .Options
        );
        await using (DrillDecoyContext context = factory.CreateDbContext())
        {
            await context.Database.EnsureCreatedAsync();
        }
        var sink = new RecordingSink();
        var log = new List<string>();
        RecordingDecoyWriter? writer = null;
        var staff = new StaffSource();
        await using LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Password.ResetMinimumDuration =
                    TimeSpan.FromMilliseconds(5);
                options.EmailLink.MinimumDuration = TimeSpan.FromMilliseconds(
                    5
                );
            },
            services: services =>
            {
                writer = new RecordingDecoyWriter(log, TimeProvider.System);
                services.AddSingleton<IHostEnvironment>(
                    new FakeEnvironment("Development")
                );
                services.AddSingleton<IDbContextFactory<DrillDecoyContext>>(
                    factory
                );
                services.AddSingleton<ISecurityAlertSink>(sink);
                services.AddSingleton<IDecoyAccountWriter>(writer);
                services.AddSingleton<IDecoyPersonaSource>(
                    new TestPersonaSource()
                );
                services.AddTasselliSecurityAlerts<DrillDecoyContext>(options =>
                {
                    options.Key = DetectionTestTime.Key(20);
                    options.FlushInterval = TimeSpan.FromMilliseconds(100);
                });
                services.AddTasselliDecoys<PasswordContext>(options =>
                {
                    options.Key = DetectionTestTime.Key(60);
                    options.EscrowRecipients =
                    [
                        System
                            .Security.Cryptography.ECDiffieHellman.Create(
                                System
                                    .Security
                                    .Cryptography
                                    .ECCurve
                                    .NamedCurves
                                    .nistP256
                            )
                            .ExportSubjectPublicKeyInfoPem(),
                    ];
                    options.ProvisioningActorKey = "svc:provisioning";
                });
                services.AddTasselliCredentials();
                services.AddSingleton<EmptyCredentials>();
                services.AddSingleton<ICredentialStore>(provider =>
                    provider.GetRequiredService<EmptyCredentials>()
                );
                services.AddSingleton<ICredentialAuthority>(provider =>
                    provider.GetRequiredService<EmptyCredentials>()
                );
                services.AddSingleton<IDrillStaffSessionSource>(staff);
                services.AddTasselliSecurityDrill(options =>
                {
                    options.Enabled = true;
                    options.Key = Key;
                    options.DeliveryTimeout = TimeSpan.FromSeconds(30);
                });
            },
            reset: true
        );
        await host.SeedAsync();
        staff.Attach(host.App.Services, host.F.Subject);
        DecoyProvisioner provisioner =
            host.App.Services.GetRequiredService<DecoyProvisioner>();
        DrillDecoySet set = await provisioner.EnsureDrillDecoysAsync(default);
        var subject = new AuthenticationSubject(
            "cloud",
            set.Account.UserId!.Value
        );
        host.Resolver.Add(set.Account.Login!, subject);
        host.Facts.Principals[subject] = new(subject, []);
        ISecurityDrill drill =
            host.App.Services.GetRequiredService<ISecurityDrill>();
        Guid[] runs = [Guid.NewGuid(), Guid.NewGuid()];

        foreach (Guid run in runs)
        {
            DrillReport report = await drill.RunAsync(
                new DrillRequest(run),
                host.Client,
                default
            );

            Assert.True(report.Passed, Describe(report));
            Assert.Equal(
                [
                    SecurityRules.DecoyLoginAttempt,
                    SecurityRules.DecoyLoginVerified,
                    SecurityRules.DecoyResetRequest,
                    SecurityRules.DecoyStaffReset,
                    SecurityRules.DecoyStaffImpersonation,
                    SecurityRules.DecoyCredentialPresented,
                    SecurityRules.DecoySessionRefused,
                    SecurityRules.DecoySessionProbe,
                    SecurityRules.DecoyCollision,
                    SecurityRules.AlertsSuppressed,
                ],
                report
                    .Steps.Where(step => step.Status == DrillStepStatus.Passed)
                    .Select(step => step.Rule)
            );
            Assert.All(
                report.Steps.Where(step =>
                    step.Status != DrillStepStatus.Passed
                ),
                step => Assert.Equal(DrillStepStatus.Skipped, step.Status)
            );
        }

        // No mail went out for a decoy, and no real account was touched.
        Assert.Empty(host.R.Mailer.Links);
        Assert.All(writer!.Created, spec =>
            Assert.Equal("drill", spec.PlacementKey)
        );

        // The drill decoys are made once and reused.
        DrillDecoySet again = await provisioner.EnsureDrillDecoysAsync(default);
        Assert.Equal(set.Account.Id, again.Account.Id);
        Assert.Equal(set.Password, again.Password);
        Assert.Equal(set.Bearer.Id, again.Bearer.Id);
        Assert.Equal(set.Exchange.Id, again.Exchange.Id);
        Assert.Single(writer!.Created);
        Assert.Empty(writer.Deleted);
        Assert.Equal(DecoyGeneration.Created, again.Account.Generation);
        Assert.True(again.Account.Drill);
        Assert.Equal(DecoyGeneration.Detached, again.Bearer.Generation);
        // No alert of a drill reached the sink without its run.
        Assert.All(sink.Alerts, alert =>
        {
            Assert.True(alert.Drill);
            Assert.Contains(alert.DrillRunId, runs.Select(run => (Guid?)run));
        });
        await using PasswordContext identity = host.F.Factory.CreateDbContext();
        string accountKey = AuthenticationRules.SubjectKey(subject);
        string[] codes = await identity
            .Set<Tasselli.Authentication.EntityFrameworkCore.AuthenticationAuditRecord>()
            .Where(row => row.AccountKey == accountKey)
            .Select(row => row.EventCode)
            .Distinct()
            .OrderBy(code => code)
            .ToArrayAsync();
        // The audit rows of the drill account that remain (design 9, plus the
        // staff reset row, and the proof and the session pair of the refused session start):
        // no API deletes audit rows. Nothing else is written for it.
        Assert.Empty(
            codes.Except([
                "Authentication.PasswordSet",
                "Authentication.PasswordRejected",
                "Authentication.PasswordResetIssued",
                "Authentication.SessionCreated",
                "Authentication.SessionRevoked",
                "Authentication.SubjectInitialized",
                "Authentication.Verified",
            ])
        );
        Assert.Contains("Authentication.PasswordSet", codes);
        Assert.Contains("Authentication.PasswordRejected", codes);
        await using DrillDecoyContext check = factory.CreateDbContext();
        Assert.Equal(
            0,
            await check.Set<SecuritySignalRecord>().CountAsync()
                + await check.Set<SecurityAlertMarkerRecord>().CountAsync()
                + await check.Set<SecurityAlertDeliveryRecord>().CountAsync()
        );
    }

    [Fact]
    public void AStaleDrillEntryRaisesARealSignalOutsideARun()
    {
        var inner = new RecordingSignalWriter();
        var entry = new DecoyEntry(
            Guid.NewGuid(),
            DecoyKind.Account,
            "drill",
            1,
            DateTimeOffset.UtcNow
        )
        {
            UserId = TestUserIds.Of("u"),
            Drill = true,
        };
        var observer = new Tasselli.Detection.Decoys.DecoyAttemptObserver(
            inner,
            _ => entry,
            () => "cloud"
        );

        observer.OnAttempt(
            new(
                AuthenticationAttemptMethod.Password,
                AuthenticationAttemptOutcome.Rejected,
                DateTimeOffset.UtcNow
            )
            {
                Decoy = true,
                DecoyEntryId = entry.Id,
            }
        );

        SecuritySignal signal = Assert.Single(inner.Signals);
        Assert.False(signal.Drill);
        Assert.Null(signal.DrillRunId);
        // The always-on writer also refuses a drill flag without a run.
        var writer = new Tasselli.Detection.Signals.SecuritySignalWriter(
            Microsoft.Extensions.Options.Options.Create(
                new DetectionOptions { Key = DetectionTestTime.Key(20) }
            )
        );
        Assert.True(writer.TryWrite(signal with { Drill = true }));
        var drained = new List<SecuritySignal>();
        writer.Drain(drained, 10);
        Assert.False(Assert.Single(drained).Drill);
    }

    [Fact]
    public async Task TheDrillPlacementIsReservedForTheDrill()
    {
        await using DecoyHost host = await DecoyHost.StartAsync();

        InvalidOperationException account =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.EnsureAccountsAsync("drill", 1, default)
            );
        InvalidOperationException credential =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                host.Provisioner.IssueCredentialAsync(
                    "drill",
                    CredentialKind.PersonalAccessToken,
                    "label",
                    default
                )
            );

        Assert.Equal(DetectionErrors.InvalidPlacement, account.Message);
        Assert.Equal(DetectionErrors.InvalidPlacement, credential.Message);
    }

    [Fact]
    public async Task ABodyOverTheLimitIsRefusedWithoutRunningAnything()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        var run = Guid.NewGuid();
        byte[] big = new byte[DrillMiddleware.MaximumBodyBytes + 1];

        using var sized = new HttpRequestMessage(
            HttpMethod.Post,
            SecurityDrillRegistration.RoutePath
        );
        sized.Content = new ByteArrayContent(big);
        sized.Headers.TryAddWithoutValidation(
            "Authorization",
            host.Token("POST", SecurityDrillRegistration.RoutePath, big, run)
        );
        using HttpResponseMessage first = await host.Client.SendAsync(sized);

        using var chunked = new HttpRequestMessage(
            HttpMethod.Post,
            SecurityDrillRegistration.RoutePath
        );
        chunked.Content = new StreamContent(new MemoryStream(big));
        chunked.Headers.TransferEncodingChunked = true;
        chunked.Headers.TryAddWithoutValidation(
            "Authorization",
            host.Token("POST", SecurityDrillRegistration.RoutePath, big, run)
        );
        using HttpResponseMessage second = await host.Client.SendAsync(chunked);

        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, first.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, second.StatusCode);
    }

    [Fact]
    public async Task ABodyOfExactlyTheLimitIsVerified()
    {
        await using DrillWebHost host = await DrillWebHost.StartAsync();
        byte[] body = new byte[DrillMiddleware.MaximumBodyBytes];
        // Not a drill request body: the route refuses it, but the token is
        // verified and spent.
        string token = host.Token(
            "POST",
            SecurityDrillRegistration.RoutePath,
            body,
            Guid.NewGuid()
        );

        using HttpResponseMessage first = await host.PostAsync(body, token);
        using HttpResponseMessage replay = await host.PostAsync(body, token);

        Assert.Equal(HttpStatusCode.BadRequest, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, replay.StatusCode);
    }

    // A run over a fake store and signal writer: with no decoys only the
    // collision, honeypot and cap steps can fire, and a delivery timeout of
    // zero ends every wait at its first read.

    [Fact]
    public async Task ARunWithoutAnIdIsRefused()
    {
        using var harness = new DrillHarness();

        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                harness.RunAsync(Guid.Empty)
        );

        Assert.Equal("request", error.ParamName);
    }

    [Fact]
    public async Task TheGateIsReadAgainOnceTheRunHoldsTheLock()
    {
        // The gate closes after the first read, while the run resolves its
        // store.
        using var harness = new DrillHarness(closeOnStore: true);

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                harness.RunAsync(Guid.NewGuid())
            );

        Assert.Equal(DetectionErrors.DrillRefused, error.Message);
    }

    [Fact]
    public async Task AFailedPurgeOfOldRowsDoesNotStopTheRun()
    {
        using var harness = new DrillHarness();
        harness.Store.FailPurge = true;
        var run = Guid.NewGuid();

        DrillReport report = await harness.RunAsync(run);

        Assert.Equal(run, report.RunId);
        Assert.Equal(12, report.Steps.Length);
    }

    [Fact]
    public async Task DecoysThatCannotBeMadeFailTheDecoySteps()
    {
        await using DecoyHost decoys = await DecoyHost.StartAsync();
        decoys.Writer.FailCreate = true;
        using var harness = new DrillHarness(services =>
            services.AddSingleton(decoys.Provisioner)
        );

        DrillReport report = await harness.RunAsync(Guid.NewGuid());

        Assert.False(report.Passed);
        Assert.All(
            report.Steps.Where(step =>
                step.Rule.StartsWith("decoy.", StringComparison.Ordinal)
                && step.Rule != SecurityRules.DecoyCollision
            ),
            step =>
            {
                Assert.Equal(DrillStepStatus.Failed, step.Status);
                Assert.Equal(
                    "the step failed: the drill decoys could not be made: InvalidOperationException",
                    step.Reason
                );
            }
        );
    }

    [Fact]
    public async Task AStepThatThrowsFailsAloneAndTheRunGoesOn()
    {
        var probe = new DrillHoneypotProbe();
        probe.Attach(true, 1, "/wp-login.php");
        using var harness = new DrillHarness(services =>
            services.AddSingleton(probe)
        );
        harness.Signals.Accept = false;

        DrillReport report = await harness.RunAsync(Guid.NewGuid());

        Assert.False(report.Passed);
        Assert.Equal(
            "the step failed: the signal queue is full",
            Failed(report, SecurityRules.DecoyCollision)
        );
        Assert.Equal(
            "the step failed: the drill client has no base address",
            Failed(report, SecurityRules.HoneypotHits)
        );
        Assert.Equal(
            "the step failed: the signal queue is full",
            Failed(report, SecurityRules.AlertsSuppressed)
        );
        // Nothing waited for a delivery: the only read is the cap step's.
        Assert.Equal(1, harness.Store.Reads);
    }

    [Theory]
    [InlineData(false, "no alert was created for the rule")]
    [InlineData(true, "the alert was not delivered to every sink in time")]
    public async Task AStepLeftAtTheDeadlineSaysWhetherItsAlertExists(
        bool created,
        string reason
    )
    {
        using var harness = new DrillHarness();
        harness.Store.Rows = () =>
            created
                ?
                [
                    new(
                        Guid.NewGuid(),
                        SecurityRules.DecoyCollision,
                        "recorder",
                        AlertDeliveryState.Pending,
                        false
                    ),
                ]
                : [];

        DrillReport report = await harness.RunAsync(Guid.NewGuid());

        Assert.Equal(reason, Failed(report, SecurityRules.DecoyCollision));
        Assert.Equal(
            "no alert was created for the rule",
            Failed(report, SecurityRules.AlertsSuppressed)
        );
        // One read before the deadline of each wait, and the cap step's.
        Assert.Equal(3, harness.Store.Reads);
    }

    // The honeypot step sends exactly the threshold of hits.
    [Fact]
    public async Task TheHoneypotStepSendsExactlyTheThresholdOfHits()
    {
        var probe = new DrillHoneypotProbe();
        probe.Attach(true, 3, "/wp-login.php");
        using var harness = new DrillHarness(services =>
            services.AddSingleton(probe)
        );
        using var hits = new CountingHandler();
        using var client = new HttpClient(hits)
        {
            BaseAddress = new Uri("http://drill.test/"),
        };

        await harness.RunAsync(Guid.NewGuid(), client);

        Assert.Equal(3, hits.Count);
    }

    // The cap step floods one signal past what the run may still take.
    [Fact]
    public async Task TheCapStepFloodsOnePastTheCap()
    {
        var signals = new FloodCounter();
        using var harness = new DrillHarness(services =>
            services.AddSingleton<ISecuritySignalWriter>(signals)
        );

        await harness.RunAsync(Guid.NewGuid());

        Assert.Equal(51, signals.Floods);
    }

    // A thousand flood signals is the largest the cap step sends; a cap that
    // needs one more skips the step.
    [Theory]
    [InlineData(999, 1000)]
    [InlineData(1000, 0)]
    public async Task TheCapStepFloodsAtMostAThousandSignals(
        int cap,
        int floods
    )
    {
        var signals = new FloodCounter();
        using var harness = new DrillHarness(services =>
        {
            services.AddSingleton<ISecuritySignalWriter>(signals);
            services.AddSingleton(
                Microsoft.Extensions.Options.Options.Create(
                    new DetectionOptions
                    {
                        Key = DetectionTestTime.Key(20),
                        FlushInterval = TimeSpan.FromMilliseconds(50),
                        MaxDrillAlertsPerRun = cap,
                    }
                )
            );
        });

        DrillReport report = await harness.RunAsync(Guid.NewGuid());

        Assert.Equal(floods, signals.Floods);
        DrillStepResult step = report.Steps.Single(step =>
            step.Rule == SecurityRules.AlertsSuppressed
        );
        if (floods == 0)
        {
            Assert.Equal(DrillStepStatus.Skipped, step.Status);
            Assert.Equal(
                "MaxDrillAlertsPerRun is too large for the cap step",
                step.Reason
            );
        }
        else
        {
            Assert.NotEqual(DrillStepStatus.Skipped, step.Status);
        }
    }

    // The deliveries are read only once the queue has drained, however long
    // that takes.
    [Fact]
    public async Task DeliveriesAreReadOnlyOnceTheQueueHasDrained()
    {
        var writer = new Tasselli.Detection.Signals.SecuritySignalWriter(
            Microsoft.Extensions.Options.Options.Create(
                new DetectionOptions { Key = DetectionTestTime.Key(20) }
            )
        );
        using var harness = new DrillHarness(services =>
        {
            services.AddSingleton(writer);
            services.AddSingleton<ISecuritySignalWriter>(writer);
        });
        var pending = new ConcurrentQueue<int>();
        harness.Store.Rows = () =>
        {
            pending.Enqueue(writer.Pending);
            return [];
        };
        using var stop = new CancellationTokenSource();
        var drain = Task.Run(async () =>
        {
            var drained = new List<SecuritySignal>();
            while (!stop.IsCancellationRequested)
            {
                if (writer.Pending > 0)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(500));
                    writer.Drain(drained, 1000);
                }
                await Task.Delay(10);
            }
        });

        try
        {
            await harness.RunAsync(Guid.NewGuid());
        }
        finally
        {
            await stop.CancelAsync();
            await drain;
        }

        Assert.NotEmpty(pending);
        Assert.All(pending, count => Assert.Equal(0, count));
    }

    [Fact]
    public async Task EveryStepIsVerifiedBeforeTheCapStepFloods()
    {
        using var harness = new DrillHarness();
        // The collision alert is delivered until the flood starts, then a
        // sink refuses it.
        harness.Store.Rows = () =>
            [
                new(
                    Guid.NewGuid(),
                    SecurityRules.DecoyCollision,
                    "recorder",
                    harness.Signals.Flooded
                        ? AlertDeliveryState.Failed
                        : AlertDeliveryState.Delivered,
                    false
                ),
            ];

        DrillReport report = await harness.RunAsync(Guid.NewGuid());

        Assert.Equal(
            DrillStepStatus.Passed,
            report
                .Steps.Single(step => step.Rule == SecurityRules.DecoyCollision)
                .Status
        );
        Assert.True(harness.Signals.Flooded);
    }

    // The drill network: a run keeps its host for Retention, then takes the
    // next host in turn; a full network drops the runs whose time is over.

    [Fact]
    public void AnExpiredRunTakesTheNextHostAndKeepsItForTheRetention()
    {
        TestClock clock = DetectionTestTime.Clock();
        var network = new DrillNetwork(clock);
        var run = Guid.NewGuid();
        byte host = Host(network, run);

        for (int i = 0; i < 3; i++)
        {
            clock.Advance(DrillNetwork.Retention);
            byte next = Host(network, run);
            Assert.Equal(host % 253 + 1, next);
            clock.Advance(DrillNetwork.Retention - TimeSpan.FromTicks(1));
            Assert.Equal(next, Host(network, run));
            host = next;
        }
    }

    [Fact]
    public void AFullNetworkDropsTheRunsWhoseRetentionEnded()
    {
        TestClock clock = DetectionTestTime.Clock();
        var network = new DrillNetwork(clock);
        for (int i = 0; i < 4_095; i++)
        {
            network.AddressFor(Guid.NewGuid());
        }
        clock.Advance(TimeSpan.FromMinutes(1));
        var live = Guid.NewGuid();
        byte host = Host(network, live);
        clock.Advance(DrillNetwork.Retention - TimeSpan.FromMinutes(1));

        network.AddressFor(Guid.NewGuid());

        var runs = (System.Collections.ICollection)
            typeof(DrillNetwork)
                .GetField(
                    "_runs",
                    BindingFlags.NonPublic | BindingFlags.Instance
                )!
                .GetValue(network)!;
        Assert.Equal(2, runs.Count);
        Assert.Equal(host, Host(network, live));
    }

    // The decoy steps on hosts that refuse or offer what they call.

    [Fact]
    public async Task ADecoyRunReportsTheLinkAndResetPathsTheHostRefuses()
    {
        await using LoginHost host = await StartDecoyDrillAsync(options =>
            options.Password.ResetNetworkLimit = new(TimeSpan.FromHours(1), 1)
        );
        var run = Guid.NewGuid();
        // The run's network already spent its one reset request.
        await using (
            AsyncServiceScope scope = host.App.Services.CreateAsyncScope()
        )
        {
            await scope
                .ServiceProvider.GetRequiredService<PasswordResetService>()
                .RequestAsync(
                    "nobody@example.test",
                    host.App.Services.GetRequiredService<DrillNetwork>()
                        .PartitionFor(run),
                    null,
                    default
                );
        }

        DrillReport report = await host
            .App.Services.GetRequiredService<ISecurityDrill>()
            .RunAsync(new DrillRequest(run), host.Client, default);

        DrillStepResult link = report.Steps.Single(step =>
            step.Rule == SecurityRules.DecoyEmailLinkRequest
        );
        Assert.Equal(DrillStepStatus.Skipped, link.Status);
        Assert.Equal(
            "email link login is not enabled on this host",
            link.Reason
        );
        Assert.Equal(
            "the step failed: Authentication.AttemptsExceeded",
            Failed(report, SecurityRules.DecoyResetRequest)
        );
    }

    [Fact]
    public async Task ADecoyRunPassesTheEmailLinkStepOnAHostThatOffersLinks()
    {
        await using LoginHost host = await StartDecoyDrillAsync(options =>
            options.LoginMethods |= LoginMethods.EmailLink
        );

        DrillReport report = await host
            .App.Services.GetRequiredService<ISecurityDrill>()
            .RunAsync(new DrillRequest(Guid.NewGuid()), host.Client, default);

        Assert.Equal(
            DrillStepStatus.Passed,
            report
                .Steps.Single(step =>
                    step.Rule == SecurityRules.DecoyEmailLinkRequest
                )
                .Status
        );
    }

    private static string Describe(DrillReport report) =>
        string.Join(
            "; ",
            report.Steps.Select(step =>
                step.Rule
                + "="
                + step.Status
                + (step.Reason is null ? "" : " (" + step.Reason + ")")
            )
        );

    private static byte[] Body(Guid run) =>
        JsonSerializer.SerializeToUtf8Bytes(new { runId = run });

    // The login host of ARunWithDecoysIsGreenTwiceAndTouchesNothingReal with
    // an email link mailer, its drill decoys made and resolvable.
    private static async Task<LoginHost> StartDecoyDrillAsync(
        Action<TasselliIdentityOptions> identity
    )
    {
        var factory = new DrillDecoyContextFactory(
            new DbContextOptionsBuilder<DrillDecoyContext>()
                .UseSqlite(
                    "Data Source="
                        + Path.Combine(
                            Path.GetTempPath(),
                            "tasselli-drill-decoys-"
                                + Guid.NewGuid().ToString("N")
                                + ".db"
                        )
                        + ";Pooling=False;Default Timeout=30"
                )
                .Options
        );
        await using (DrillDecoyContext context = factory.CreateDbContext())
        {
            await context.Database.EnsureCreatedAsync();
        }
        LoginHost host = await LoginHost.StartAsync(
            identity: options =>
            {
                options.Password.ResetMinimumDuration =
                    TimeSpan.FromMilliseconds(5);
                options.EmailLink.MinimumDuration = TimeSpan.FromMilliseconds(
                    5
                );
                identity(options);
            },
            services: services =>
            {
                services.AddSingleton<IHostEnvironment>(
                    new FakeEnvironment("Development")
                );
                services.AddSingleton<IDbContextFactory<DrillDecoyContext>>(
                    factory
                );
                services.AddSingleton<ISecurityAlertSink>(new RecordingSink());
                services.AddSingleton<IDecoyAccountWriter>(
                    new RecordingDecoyWriter([], TimeProvider.System)
                );
                services.AddSingleton<IDecoyPersonaSource>(
                    new TestPersonaSource()
                );
                services.AddSingleton<IEmailLinkLoginMailer>(
                    new EmailLinkLoginTests.LinkMailer()
                );
                services.AddTasselliSecurityAlerts<DrillDecoyContext>(options =>
                {
                    options.Key = DetectionTestTime.Key(20);
                    options.FlushInterval = TimeSpan.FromMilliseconds(100);
                });
                services.AddTasselliDecoys<PasswordContext>(options =>
                {
                    options.Key = DetectionTestTime.Key(60);
                    options.EscrowRecipients =
                    [
                        System
                            .Security.Cryptography.ECDiffieHellman.Create(
                                System
                                    .Security
                                    .Cryptography
                                    .ECCurve
                                    .NamedCurves
                                    .nistP256
                            )
                            .ExportSubjectPublicKeyInfoPem(),
                    ];
                    options.ProvisioningActorKey = "svc:provisioning";
                });
                services.AddTasselliCredentials();
                services.AddSingleton<EmptyCredentials>();
                services.AddSingleton<ICredentialStore>(provider =>
                    provider.GetRequiredService<EmptyCredentials>()
                );
                services.AddSingleton<ICredentialAuthority>(provider =>
                    provider.GetRequiredService<EmptyCredentials>()
                );
                services.AddTasselliSecurityDrill(options =>
                {
                    options.Enabled = true;
                    options.Key = Key;
                    options.DeliveryTimeout = TimeSpan.FromSeconds(2);
                });
            },
            reset: true
        );
        await host.SeedAsync();
        DrillDecoySet set = await host
            .App.Services.GetRequiredService<DecoyProvisioner>()
            .EnsureDrillDecoysAsync(default);
        var subject = new AuthenticationSubject(
            "cloud",
            set.Account.UserId!.Value
        );
        host.Resolver.Add(set.Account.Login!, subject);
        host.Facts.Principals[subject] = new(subject, []);
        return host;
    }

    private static string? Failed(DrillReport report, string rule)
    {
        DrillStepResult step = report.Steps.Single(step => step.Rule == rule);
        Assert.Equal(DrillStepStatus.Failed, step.Status);
        return step.Reason;
    }

    private static byte Host(DrillNetwork network, Guid run) =>
        network.AddressFor(run).GetAddressBytes()[3];

    internal readonly record struct DrillResidue(int Rows)
    {
        public static DrillResidue None => new(0);
    }

    internal sealed class FakeEnvironment(string name) : IHostEnvironment
    {
        public string Name { get; set; } = name;
        public string EnvironmentName
        {
            get => Name;
            set => Name = value;
        }
        public string ApplicationName { get; set; } = "test";
        public string ContentRootPath { get; set; } = "/";
        public Microsoft.Extensions.FileProviders.IFileProvider ContentRootFileProvider
        {
            get => new Microsoft.Extensions.FileProviders.NullFileProvider();
            set { }
        }
    }

    private sealed class EmptyCredentials
        : ICredentialStore,
            ICredentialAuthority
    {
        public Task<bool> TryCreateAsync(
            CredentialActor actor,
            CredentialRecord record,
            int maximumActive,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<CredentialRecord?> FindAsync(
            string id,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialRecord?>(null);

        public Task<bool> TryAddAccessAsync(
            MachineAccessRecord access,
            long ownerVersion,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<MachineAccessRecord?> FindAccessAsync(
            string hash,
            CancellationToken cancellationToken
        ) => Task.FromResult<MachineAccessRecord?>(null);

        public Task<bool> RevokeAsync(
            CredentialActor actor,
            string id,
            DateTimeOffset now,
            CancellationToken cancellationToken
        ) => Task.FromResult(false);

        public Task<CredentialAdmission?> AuthorizeCreationAsync(
            CredentialActor actor,
            CredentialIssueRequest request,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(null);

        public Task<CredentialAdmission?> ResolveAsync(
            CredentialOwner owner,
            string audience,
            CancellationToken cancellationToken
        ) => Task.FromResult<CredentialAdmission?>(null);
    }

    // A real staff session for the impersonation step, minted on demand.
    private sealed class StaffSource : IDrillStaffSessionSource
    {
        private IServiceProvider? _services;
        private AuthenticationSubject? _staff;

        public void Attach(
            IServiceProvider services,
            AuthenticationSubject staff
        )
        {
            _services = services;
            _staff = staff;
        }

        public async ValueTask<(
            SessionIdentity Actor,
            ImpersonationGrant Grant,
            string ActorKey
        )> GetAsync(CancellationToken cancellationToken)
        {
            await using AsyncServiceScope scope = _services!.CreateAsyncScope();
            IServiceProvider provider = scope.ServiceProvider;
            var client = new SessionClient(
                SessionProfile.Native,
                "ios",
                AuthenticationRules.Token()
            );
            AuthenticationTicket proof = await provider
                .GetRequiredService<AuthenticationActorScope>()
                .RunAsAsync(
                    new AuthenticationActor(
                        _staff,
                        client.Binding,
                        _services!
                            .GetRequiredService<TimeProvider>()
                            .GetUtcNow(),
                        AuthenticationAssurance.Primary,
                        null
                    ),
                    () =>
                        provider
                            .GetRequiredService<StrongAuthenticationService>()
                            .CompletePrimaryLoginAsync(cancellationToken)
                );
            SessionGrant grant = await provider
                .GetRequiredService<InteractiveSessionService>()
                .LoginAsync(
                    _staff!,
                    proof.Token,
                    InteractiveSessionService.NewRequestId(),
                    client,
                    cancellationToken
                );
            return (
                new SessionIdentity(grant.Session, ["staff"]),
                new ImpersonationGrant(TimeSpan.FromHours(1)),
                AuthenticationRules.SubjectKey(_staff!)
            );
        }
    }

    private sealed class RecordingSink : ISecurityAlertSink
    {
        public ConcurrentQueue<SecurityAlert> Alerts { get; } = new();

        public string Name => "recorder";

        public Task DeliverAsync(
            SecurityAlert alert,
            CancellationToken cancellationToken
        )
        {
            Alerts.Enqueue(alert);
            return Task.CompletedTask;
        }
    }

    private sealed class RefusingSink(string name) : ISecurityAlertSink
    {
        public string Name { get; } = name;

        public Task DeliverAsync(
            SecurityAlert alert,
            CancellationToken cancellationToken
        ) => throw new InvalidOperationException("permanent");
    }

    private sealed class FakeDrillStore : IDrillStore
    {
        public bool FailPurge { get; set; }
        public Func<ImmutableArray<DrillDelivery>> Rows { get; set; } =
            () => [];
        public int Reads { get; private set; }

        public Task<ImmutableArray<DrillDelivery>> ListDeliveriesAsync(
            Guid runId,
            CancellationToken cancellationToken
        )
        {
            Reads++;
            return Task.FromResult(Rows());
        }

        public Task<int> DeleteRunAsync(
            Guid runId,
            CancellationToken cancellationToken
        ) => Task.FromResult(0);

        public Task<int> DeleteStaleAsync(
            DateTimeOffset olderThan,
            CancellationToken cancellationToken
        ) =>
            FailPurge
                ? Task.FromException<int>(new InvalidOperationException("down"))
                : Task.FromResult(0);
    }

    private sealed class FakeSignalWriter : ISecuritySignalWriter
    {
        public bool Accept { get; set; } = true;
        public bool Flooded { get; private set; }

        public bool TryWrite(SecuritySignal signal)
        {
            Flooded |= signal.Rule == SecurityDrill.FloodRule;
            return Accept;
        }
    }

    // Counts the flood signals; accepts every signal.
    private sealed class FloodCounter : ISecuritySignalWriter
    {
        private int _floods;

        public int Floods => Volatile.Read(ref _floods);

        public bool TryWrite(SecuritySignal signal)
        {
            if (signal.Rule == SecurityDrill.FloodRule)
            {
                Interlocked.Increment(ref _floods);
            }
            return true;
        }
    }

    // Answers every request as an unknown path and counts them.
    private sealed class CountingHandler : HttpMessageHandler
    {
        private int _count;

        public int Count => Volatile.Read(ref _count);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _count);
            return Task.FromResult(
                new HttpResponseMessage(HttpStatusCode.NotFound)
            );
        }
    }

    // The drill over the fakes, behind an open gate, with a client that has
    // no base address.
    private sealed class DrillHarness : IDisposable
    {
        private readonly FakeEnvironment _environment = new("Development");
        private readonly ServiceProvider _provider;
        private readonly SecurityDrill _drill;
        private readonly HttpClient _client = new();

        public FakeDrillStore Store { get; } = new();
        public FakeSignalWriter Signals { get; } = new();

        public DrillHarness(
            Action<IServiceCollection>? more = null,
            bool closeOnStore = false
        )
        {
            var services = new ServiceCollection();
            services.AddSingleton<IDrillStore>(_ =>
            {
                if (closeOnStore)
                {
                    _environment.Name = "Production";
                }
                return Store;
            });
            services.AddSingleton<ISecuritySignalWriter>(Signals);
            services.AddSingleton(
                Microsoft.Extensions.Options.Options.Create(
                    new DetectionOptions
                    {
                        Key = DetectionTestTime.Key(20),
                        FlushInterval = TimeSpan.FromMilliseconds(50),
                    }
                )
            );
            more?.Invoke(services);
            _provider = services.BuildServiceProvider();
            IOptions<DrillOptions> options =
                Microsoft.Extensions.Options.Options.Create(
                    new DrillOptions
                    {
                        Enabled = true,
                        Key = Key,
                        DeliveryTimeout = TimeSpan.Zero,
                    }
                );
            _drill = new SecurityDrill(
                _provider,
                options,
                new DrillGateState(options, _environment),
                new DrillNetwork(TimeProvider.System),
                TimeProvider.System,
                Microsoft
                    .Extensions
                    .Logging
                    .Abstractions
                    .NullLogger<SecurityDrill>
                    .Instance
            );
        }

        public Task<DrillReport> RunAsync(Guid run) =>
            _drill.RunAsync(new DrillRequest(run), _client, default);

        public Task<DrillReport> RunAsync(Guid run, HttpClient client) =>
            _drill.RunAsync(new DrillRequest(run), client, default);

        public void Dispose()
        {
            _drill.Dispose();
            _provider.Dispose();
            _client.Dispose();
        }
    }

    private sealed class DrillContext(DbContextOptions<DrillContext> options)
        : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder) =>
            modelBuilder.AddTasselliSecurityAlertTables();
    }

    private sealed class DrillDecoyContext(
        DbContextOptions<DrillDecoyContext> options
    ) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.AddTasselliSecurityAlertTables();
            modelBuilder.AddTasselliDecoyRegistryTable();
        }
    }

    private sealed class DrillDecoyContextFactory(
        DbContextOptions<DrillDecoyContext> options
    ) : IDbContextFactory<DrillDecoyContext>
    {
        public DrillDecoyContext CreateDbContext() => new(options);
    }

    private sealed class DrillContextFactory(
        DbContextOptions<DrillContext> options
    ) : IDbContextFactory<DrillContext>
    {
        public DrillContext CreateDbContext() => new(options);
    }

    private sealed class UnusedWriter : ISecuritySignalWriter
    {
        public bool TryWrite(SecuritySignal signal) =>
            throw new NotSupportedException();
    }

    // The alert stack over SQLite with the real clock and a recording sink,
    // honeypots on a trusted address and the drill route, behind a test
    // server whose own address is none.
    private sealed class DrillWebHost : IAsyncDisposable
    {
        private readonly string _path = Path.Combine(
            Path.GetTempPath(),
            "tasselli-drill-" + Guid.NewGuid().ToString("N") + ".db"
        );
        private readonly DrillContextFactory _factory;

        public WebApplication App { get; }

        public RecordingSink Sink { get; } = new();

        public HttpClient Client => App.GetTestClient();

        public DetectionOptions Detection =>
            App.Services.GetRequiredService<IOptions<DetectionOptions>>().Value;

        private DrillWebHost(
            string environment,
            Action<DrillOptions>? drill,
            Action<IServiceCollection>? more,
            bool map
        )
        {
            _factory = new DrillContextFactory(
                new DbContextOptionsBuilder<DrillContext>()
                    .UseSqlite(
                        "Data Source="
                            + _path
                            + ";Pooling=False;Default Timeout=30"
                    )
                    .Options
            );
            using (DrillContext context = _factory.CreateDbContext())
            {
                context.Database.EnsureCreated();
            }
            WebApplicationBuilder builder = WebApplication.CreateBuilder(
                new WebApplicationOptions { EnvironmentName = environment }
            );
            builder.WebHost.UseTestServer();
            builder.Services.AddSingleton<IDbContextFactory<DrillContext>>(
                _factory
            );
            builder.Services.AddSingleton<ISecurityAlertSink>(Sink);
            more?.Invoke(builder.Services);
            builder.Services.AddTasselliSecurityAlerts<DrillContext>(options =>
            {
                options.Key = DetectionTestTime.Key(20);
                options.FlushInterval = TimeSpan.FromMilliseconds(100);
            });
            builder.Services.AddSingleton(
                new LoginNetworkKeys(
                    Microsoft.Extensions.Options.Options.Create(
                        new PasswordCredentialOptions()
                    ),
                    Microsoft.Extensions.Options.Options.Create(
                        new TasselliIdentityOptions()
                    )
                )
            );
            builder.Services.AddTasselliSecurityDrill(options =>
            {
                options.Enabled = true;
                options.Key = Key;
                options.DeliveryTimeout = TimeSpan.FromSeconds(30);
                drill?.Invoke(options);
            });
            builder.Services.AddSingleton(
                new DrillLoopback(_ => App!.GetTestClient())
            );
            App = builder.Build();
            if (map)
            {
                App.UseTasselliHoneypots(options =>
                {
                    options.TrustedClientAddress = true;
                    options.AggregateWindow = TimeSpan.FromSeconds(1);
                });
                App.UseRouting();
                App.MapTasselliSecurityDrill();
                App.MapGet("/whoami", (HttpContext http) =>
                    http.Connection.RemoteIpAddress?.ToString() ?? "none"
                );
            }
        }

        public static async Task<DrillWebHost> StartAsync(
            string environment = "Development",
            Action<DrillOptions>? drill = null,
            Action<IServiceCollection>? more = null,
            bool map = true
        )
        {
            var host = new DrillWebHost(environment, drill, more, map);
            await host.App.StartAsync();
            return host;
        }

        public string Token(
            string method,
            string path,
            byte[] body,
            Guid run
        ) =>
            DrillTokenFormat.Create(
                Key.ToArray(),
                method,
                path,
                body,
                run,
                DateTimeOffset.UtcNow
            );

        public async Task<HttpResponseMessage> PostAsync(
            byte[] body,
            string? token
        )
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Post,
                SecurityDrillRegistration.RoutePath
            );
            request.Content = new ByteArrayContent(body);
            request.Content.Headers.ContentType = new("application/json");
            if (token is not null)
            {
                request.Headers.TryAddWithoutValidation("Authorization", token);
            }
            return await Client.SendAsync(request);
        }

        public async Task<string> WhoAmIAsync(Guid? run)
        {
            using var request = new HttpRequestMessage(
                HttpMethod.Get,
                "/whoami"
            );
            if (run is { } id)
            {
                request.Headers.TryAddWithoutValidation(
                    "Authorization",
                    Token("GET", "/whoami", [], id)
                );
            }
            using HttpResponseMessage response = await Client.SendAsync(
                request
            );
            return await response.Content.ReadAsStringAsync();
        }

        public async Task<DrillReport> RunAsync(Guid run)
        {
            byte[] body = Body(run);
            using HttpResponseMessage response = await PostAsync(
                body,
                Token("POST", SecurityDrillRegistration.RoutePath, body, run)
            );
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return (
                await response.Content.ReadFromJsonAsync<DrillReport>(
                    new JsonSerializerOptions(JsonSerializerDefaults.Web)
                )
            )!;
        }

        // Rows of the run (null: rows that belong to no run) in the three
        // detection tables.
        public async Task<DrillResidue> ResidueAsync(Guid? run)
        {
            await using DrillContext context = _factory.CreateDbContext();
            int rows =
                await context
                    .Set<SecuritySignalRecord>()
                    .CountAsync(row => row.DrillRunId == run)
                + await context
                    .Set<SecurityAlertMarkerRecord>()
                    .CountAsync(row => row.DrillRunId == run)
                + await context
                    .Set<SecurityAlertDeliveryRecord>()
                    .CountAsync(row => row.DrillRunId == run);
            return new DrillResidue(rows);
        }

        // One signal, one marker and one delivery of the run, hoursAgo old.
        public async Task SeedAsync(Guid? run, int hoursAgo)
        {
            long bucket =
                (DateTimeOffset.UtcNow - TimeSpan.FromHours(hoursAgo)).UtcTicks
                / TimeSpan.TicksPerHour
                * TimeSpan.TicksPerHour;
            await using DrillContext context = _factory.CreateDbContext();
            context.Add(
                new SecuritySignalRecord
                {
                    Id = Guid.NewGuid(),
                    HourBucket = bucket,
                    Sealed = new byte[1052],
                    DrillRunId = run,
                    ExpiresBucket = bucket + TimeSpan.TicksPerDay * 30,
                }
            );
            context.Add(
                new SecurityAlertMarkerRecord
                {
                    Key =
                        Guid.NewGuid().ToString("N")
                        + Guid.NewGuid().ToString("N"),
                    WindowEndBucket = bucket + TimeSpan.TicksPerHour,
                    ExpiresBucket = bucket + TimeSpan.TicksPerDay * 30,
                    DrillRunId = run,
                }
            );
            context.Add(
                new SecurityAlertDeliveryRecord
                {
                    Id = Guid.NewGuid(),
                    AlertId = Guid.NewGuid(),
                    Sink = "recorder",
                    State = AlertDeliveryState.Delivered,
                    DueUtcTicks = bucket,
                    Sealed = new byte[4124],
                    CreatedBucket = bucket,
                    DrillRunId = run,
                }
            );
            await context.SaveChangesAsync();
        }

        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
            foreach (
                string file in Directory.GetFiles(
                    Path.GetDirectoryName(_path)!,
                    Path.GetFileName(_path) + "*"
                )
            )
            {
                try
                {
                    File.Delete(file);
                }
                catch (IOException) { }
            }
        }
    }
}
