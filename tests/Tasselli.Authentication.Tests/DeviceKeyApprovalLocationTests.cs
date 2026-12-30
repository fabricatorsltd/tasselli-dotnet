using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Detection;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;

namespace Tasselli.Integrations.Tests;

// RFC 0011, Location port: what the app is shown, what is kept and for how
// long. The meter is process wide, so these tests run alone.
[Collection(AccessMetricsCollection.Name)]
public sealed class DeviceKeyApprovalLocationTests
{
    private const string InvalidProof = "Authentication.InvalidProof";
    private static readonly TimeSpan Guard = TimeSpan.FromSeconds(30);

    private static readonly ApproximateLocation Milan = new(
        "IT",
        "Lombardy",
        "Milan",
        50
    )
    {
        Latitude = 45.4642,
        Longitude = 9.19,
    };

    private static readonly ApproximateLocation Kept = Milan with
    {
        Latitude = 45.5,
        Longitude = 9.2,
    };

    [Fact]
    public async Task TheAppSeesTheLocationThatTheBeginLookedUpOnce()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        var resolver = new FakeLocations(Milan);
        h.Locations = resolver;

        DeviceKeyApprovalStarted started = await h.BeginAsync();
        Assert.Equal(Kept, (await h.OpenAsync(started.ApprovalId)).Location);
        Assert.Equal(Kept, (await h.OpenAsync(started.ApprovalId)).Location);
        DeviceKeyChallenge message = await h.NumberAsync(
            started.ApprovalId,
            started.Number
        );
        await h.SignAsync(message);
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);

        Assert.Equal([IPAddress.Parse("8.8.8.8")], resolver.Asked);
        Assert.Equal("location resolved", sink.Counted.First());
        Assert.Single(sink.Counted, item => item.Contains("location"));
        string[] lines = DeviceKeyApprovalHarness.Lines(message);
        Assert.Equal(12, lines.Length);
        Assert.DoesNotContain(lines, line =>
            line.Contains("Milan") || line.Contains("45.")
        );
    }

    [Fact]
    public async Task WithoutAResolverNothingIsLookedUpOrCounted()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
        Assert.Equal(["requests step-up"], sink.Counted);
        // The stored state is the one of a host that never had the port.
        using var stored = JsonDocument.Parse(
            (await h.RowAsync(started.ApprovalId))!.VerifierState
        );
        Assert.Equal(
            [
                "Purpose",
                "RequesterBindingHash",
                "Number",
                "SessionVersion",
                "Status",
                "ContinuationId",
                "ActionChallengeId",
                "Action",
                "ApproverBindingHash",
                "NumberAttempts",
                "ApproverKeyId",
                "Message",
            ],
            stored.RootElement.EnumerateObject().Select(item => item.Name)
        );
    }

    [Theory]
    [InlineData(null)]
    [InlineData("127.0.0.1")]
    [InlineData("10.0.0.1")]
    [InlineData("172.16.0.1")]
    [InlineData("192.168.1.1")]
    [InlineData("169.254.1.1")]
    [InlineData("100.64.0.1")]
    [InlineData("192.0.2.45")]
    [InlineData("198.51.100.7")]
    [InlineData("203.0.113.9")]
    [InlineData("224.0.0.1")]
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("::1")]
    [InlineData("fe80::1")]
    [InlineData("fc00::1")]
    [InlineData("2001:db8::1")]
    public async Task AnAddressThatIsNotPublicIsNeverLookedUp(string? address)
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        var resolver = new FakeLocations(Milan);
        h.Locations = resolver;
        h.Requester = address is null ? null : IPAddress.Parse(address);

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
        Assert.Empty(resolver.Asked);
        Assert.Equal(["location none", "requests step-up"], sink.Counted);
    }

    [Fact]
    public async Task AnAddressWithNoLocationIsNoFailure()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Locations = new FakeLocations((ApproximateLocation?)null);

        DeviceKeyApprovalStarted started = await h.BeginAsync();

        Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
        Assert.Equal(["location none", "requests step-up"], sink.Counted);
    }

    // The last one never answers and ignores its token.
    [Theory]
    [InlineData("throws")]
    [InlineData("fails")]
    [InlineData("invalid")]
    [InlineData("hangs")]
    public async Task AFailedLookupStopsNoApproval(string how)
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Options.LocationTimeout = TimeSpan.FromMilliseconds(100);
        h.Locations = new FakeLocations(_ =>
            how switch
            {
                "throws" => throw new InvalidOperationException("Down."),
                "fails" => Task.FromException<ApproximateLocation?>(
                    new HttpRequestException("Down.")
                ),
                "invalid" => Task.FromResult<ApproximateLocation?>(
                    Milan with
                    {
                        Longitude = null,
                    }
                ),
                _ => new TaskCompletionSource<ApproximateLocation?>().Task,
            }
        );

        DeviceKeyApprovalStarted started = await h.BeginAsync()
            .WaitAsync(TimeSpan.FromSeconds(30));

        Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
        await h.SignAsync(
            await h.NumberAsync(started.ApprovalId, started.Number)
        );
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
        Assert.Equal("location failed", sink.Counted.First());
    }

    [Fact]
    public async Task AResolverThatCannotBeBuiltStopsNoLoginAndNoApproval()
    {
        using var sink = new TelemetrySink();
        const StrongAuthenticationMethods both =
            StrongAuthenticationMethods.DeviceKey
            | StrongAuthenticationMethods.DeviceKeyApproval;
        int built = 0;
        await using LoginHost host = await DeviceKeyLoginHttpTests.StartAsync(
            options =>
            {
                options.StepUpMethods |= both;
                options.AccountChange.Mode = AccountChangeMode.FreshFactor;
                options.Mfa.Required = true;
                options.Mfa.AllowedFactors = both;
            },
            more: services =>
                services
                    .Configure<StrongAuthenticationOptions>(options =>
                        options.Methods |= both
                    )
                    .AddTasselliDeviceKeyApprovals(options =>
                    {
                        options.Link = "https://app.example.com/approve";
                        options.LocationTimeout = TimeSpan.FromSeconds(3);
                    })
                    .AddScoped<IApproximateLocationResolver>(_ =>
                    {
                        Interlocked.Increment(ref built);
                        throw new InvalidOperationException("No database.");
                    })
        );
        host.Peer = "8.8.8.8";
        using ECDsa key = DeviceKeyLoginHttpTests.NewKey();
        await host.SeedAsync();
        await DeviceKeyLoginHttpTests.SeedKeyAsync(host, key);
        LoginClient browser = await host.ClientAsync(SessionProfile.Browser);

        JsonElement login = await LoginHost.ValueAsync(
            await browser.LoginAsync()
        );
        Assert.Equal(0, built);
        JsonElement started = await LoginHost.ValueAsync(
            await browser.PostAsync(
                browser.Path("/second-factor/device-key-approval"),
                new
                {
                    continuation = login
                        .GetProperty("continuation")
                        .GetString(),
                }
            )
        );

        Assert.True(started.TryGetProperty("approvalId", out _));
        Assert.Equal(1, built);
        Assert.Equal(["location failed", "requests sign-in"], sink.Counted);
    }

    [Fact]
    public async Task AResolverThatBlocksItsThreadHoldsNoApproval()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Options.LocationTimeout = TimeSpan.FromMilliseconds(100);
        using var release = new ManualResetEventSlim();
        TaskCompletionSource left = NewSignal();
        h.Locations = new FakeLocations(_ =>
        {
            release.Wait(CancellationToken.None);
            left.SetResult();
            return Task.FromResult<ApproximateLocation?>(Milan);
        });

        try
        {
            // Off this thread: without the protection the begin blocks its own.
            DeviceKeyApprovalStarted started = await Task.Run(() =>
                    h.BeginAsync()
                )
                .WaitAsync(Guard);

            Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
            Assert.Equal(["location failed", "requests step-up"], sink.Counted);
        }
        finally
        {
            release.Set();
            await left.Task.WaitAsync(Guard);
        }
    }

    // The callback blocks first, then throws: neither reaches the begin.
    [Fact]
    public async Task ATimeoutCancelsTheResolverWhoseCallbackStopsNoApproval()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Options.LocationTimeout = TimeSpan.FromMilliseconds(100);
        using var release = new ManualResetEventSlim();
        TaskCompletionSource cancelled = NewSignal();
        TaskCompletionSource left = NewSignal();
        h.Locations = new FakeLocations(async token =>
        {
            token.Register(() =>
            {
                cancelled.SetResult();
                release.Wait(CancellationToken.None);
                left.SetResult();
                throw new InvalidOperationException("Callback.");
            });
            await left.Task;
            return Milan;
        });

        try
        {
            DeviceKeyApprovalStarted started = await Task.Run(() =>
                    h.BeginAsync()
                )
                .WaitAsync(Guard);

            await cancelled.Task.WaitAsync(Guard);
            Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
            Assert.Equal(["location failed", "requests step-up"], sink.Counted);
        }
        finally
        {
            release.Set();
        }
        await left.Task.WaitAsync(Guard);
    }

    [Fact]
    public async Task AScopedResolverLivesAsLongAsItsLookupNotAsTheRequest()
    {
        var answer = new TaskCompletionSource<ApproximateLocation?>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        List<ScopedLocations> built = [];
        await using ServiceProvider provider = new ServiceCollection()
            .AddScoped<IApproximateLocationResolver>(_ =>
            {
                var resolver = new ScopedLocations(answer.Task);
                built.Add(resolver);
                return resolver;
            })
            .BuildServiceProvider(
                new ServiceProviderOptions { ValidateScopes = true }
            );
        Task<ApproximateLocation?> lookup;
        await using (AsyncServiceScope request = provider.CreateAsyncScope())
        {
            lookup = ApproximateLocations.From(request.ServiceProvider)!(
                IPAddress.Parse("8.8.8.8"),
                default
            );
        }

        ScopedLocations resolver = Assert.Single(built);
        Assert.False(resolver.Disposed);
        answer.SetResult(Milan);
        Assert.Equal(Milan, await lookup.WaitAsync(Guard));
        Assert.True(resolver.Disposed);
    }

    [Fact]
    public async Task ABrowserThatGoesAwayDuringTheLookupIsNoFailedLookup()
    {
        using var sink = new TelemetrySink();
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        using var gone = new CancellationTokenSource();
        h.Locations = new FakeLocations(async token =>
        {
            await gone.CancelAsync();
            token.ThrowIfCancellationRequested();
            return Milan;
        });

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            h.Browser.BeginDeviceKeyApprovalStepUpAsync(
                null,
                false,
                h.Requester,
                true,
                gone.Token
            )
        );

        Assert.Empty(sink.Counted);
    }

    [Theory]
    [InlineData(1, true, true, 11)]
    [InlineData(11, true, true, 11)]
    [InlineData(12, true, true, 12)]
    [InlineData(100, true, true, 100)]
    [InlineData(101, false, true, 101)]
    [InlineData(500, false, true, 500)]
    [InlineData(501, false, false, 501)]
    [InlineData(20_000, false, false, 20_000)]
    public void AWiderAreaKeepsLess(
        int radius,
        bool city,
        bool region,
        int kept
    )
    {
        Assert.Equal(
            new ApproximateLocation(
                "IT",
                region ? "Lombardy" : null,
                city ? "Milan" : null,
                kept
            )
            {
                Latitude = city ? 45.5 : null,
                Longitude = city ? 9.2 : null,
            },
            ApproximateLocations.Coarsen(
                Milan with
                {
                    RadiusKilometers = radius,
                }
            )
        );
    }

    [Theory]
    [InlineData(45.4499, 9.1501, 45.4, 9.2)]
    [InlineData(-45.4642, -9.19, -45.5, -9.2)]
    [InlineData(0.25, -0.25, 0.3, -0.3)]
    [InlineData(-0.04, 0.04, 0d, 0d)]
    [InlineData(90d, 180d, 90d, 180d)]
    [InlineData(-90d, -180d, -90d, -180d)]
    public void TheCenterIsKeptWithOneDecimal(
        double latitude,
        double longitude,
        double keptLatitude,
        double keptLongitude
    )
    {
        ApproximateLocation kept = ApproximateLocations.Coarsen(
            Milan with
            {
                Latitude = latitude,
                Longitude = longitude,
            }
        );

        Assert.Equal(keptLatitude, kept.Latitude);
        Assert.Equal(keptLongitude, kept.Longitude);
        Assert.False(
            kept.Latitude == 0 && double.IsNegative(kept.Latitude.Value)
        );
    }

    [Fact]
    public void WordsAloneKeepTheirRadiusAndTheCountryIsUpperCase() =>
        Assert.Equal(
            new ApproximateLocation("IT", null, "Milan", 1),
            ApproximateLocations.Coarsen(new("it", null, "Milan", 1))
        );

    [Fact]
    public void AnInvalidValueIsRefusedWhole()
    {
        ApproximateLocation wide = Milan with { RadiusKilometers = 900 };
        ApproximateLocation[] refused =
        [
            Milan with
            {
                Country = null!,
            },
            Milan with
            {
                Country = "ITA",
            },
            Milan with
            {
                Country = "1T",
            },
            Milan with
            {
                Region = "",
            },
            Milan with
            {
                Region = new string('a', 65),
            },
            Milan with
            {
                City = "Mil\nan",
            },
            Milan with
            {
                RadiusKilometers = 0,
            },
            Milan with
            {
                RadiusKilometers = 20_001,
            },
            Milan with
            {
                Latitude = null,
            },
            Milan with
            {
                Longitude = null,
            },
            Milan with
            {
                Latitude = 90.01,
            },
            Milan with
            {
                Latitude = -90.01,
            },
            Milan with
            {
                Latitude = double.NaN,
            },
            Milan with
            {
                Longitude = 180.01,
            },
            Milan with
            {
                Longitude = -180.01,
            },
            Milan with
            {
                Longitude = double.PositiveInfinity,
            },
            // Also what a wide area would drop.
            wide with
            {
                City = " ",
            },
            wide with
            {
                Latitude = 91,
            },
        ];

        Assert.All(refused, value =>
            Assert.Throws<StrongAuthenticationException>(() =>
                ApproximateLocations.Coarsen(value)
            )
        );
    }

    [Theory]
    [InlineData("cancelled")]
    [InlineData("notMe")]
    [InlineData("number")]
    [InlineData("signature")]
    [InlineData("replaced")]
    [InlineData("approved")]
    [InlineData("redeemed")]
    public Task AnApprovalThatEndsLosesItsLocation(string how) =>
        EndAsync(how, ApprovalBackend.Sqlite);

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresAnApprovalThatEndsLosesItsLocation()
    {
        await EndAsync("notMe", ApprovalBackend.Server);
        await EndAsync("replaced", ApprovalBackend.Server);
        await EndAsync("redeemed", ApprovalBackend.Server);
    }

    // The payload as 0.40.0 writes it.
    [Fact]
    public async Task AnApprovalOfTheReleaseBeforeStillOpensAndIsApproved()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Locations = new FakeLocations(Milan);
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        AuthenticationChallenge row = (await h.RowAsync(started.ApprovalId))!;
        string requester = DeviceKeyApprovalMessage.RequesterHash(
            DeviceKeyApprovalHarness.BrowserBinding
        );
        Assert.True(
            await h.Store.UpdateChallengeAsync(
                row with
                {
                    VerifierState =
                        """{"Purpose":1,"RequesterBindingHash":"""
                        + "\""
                        + requester
                        + "\""
                        + ""","Number":"47","SessionVersion":0,"Status":0,"ContinuationId":null,"ActionChallengeId":null,"Action":null,"ApproverBindingHash":null,"NumberAttempts":0,"ApproverKeyId":null,"Message":null}""",
                },
                row.Version,
                h.Clock.GetUtcNow(),
                null,
                default
            )
        );

        Assert.Null((await h.OpenAsync(started.ApprovalId)).Location);
        await h.SignAsync(await h.NumberAsync(started.ApprovalId, "47"));
        Assert.NotNull((await h.PollAsync(started.ApprovalId)).Ticket);
    }

    // Never as a placement key, which would make one alert of the reports of
    // several people.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AReportSignalsTheCountryAlone(bool located)
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        h.Locations = located ? new FakeLocations(Milan) : null;
        DeviceKeyApprovalStarted started = await h.BeginAsync();

        await h.Phone.RefuseDeviceKeyApprovalAsync(
            started.ApprovalId,
            true,
            default
        );

        SecuritySignal signal = Assert.Single(h.Signals.Written);
        Assert.Equal(
            "The person refused an approval as not theirs."
                + (located ? " Country: IT." : ""),
            signal.Detail
        );
        Assert.Null(signal.PlacementKey);
        Assert.Null(signal.SourcePartition);
    }

    [Fact]
    public async Task ASlowLookupNeverOutlivesTheSignIn()
    {
        await using DeviceKeyApprovalHarness h = await CreateAsync();
        var slow = TimeSpan.FromSeconds(2);
        h.Locations = new FakeLocations(_ =>
        {
            h.Clock.Advance(slow);
            return Task.FromResult<ApproximateLocation?>(Milan);
        });
        DateTimeOffset end = h.Clock.GetUtcNow().AddSeconds(30);

        Task<DeviceKeyApprovalStarted> BeginAsync() =>
            h.Browser.BeginDeviceKeyApprovalLoginAsync(
                Guid.NewGuid(),
                end,
                new(0, 0, 0),
                null,
                h.Requester,
                default
            );

        Assert.Equal(end, (await BeginAsync()).ExpiresAt);
        slow = TimeSpan.FromSeconds(28);
        Assert.Equal(
            InvalidProof,
            await DeviceKeyApprovalHarness.CodeAsync(BeginAsync)
        );
    }

    private static async Task EndAsync(string how, ApprovalBackend backend)
    {
        await using DeviceKeyApprovalHarness h =
            await DeviceKeyApprovalHarness.CreateAsync(backend);
        h.Locations = new FakeLocations(Milan);
        h.Options.MaximumNumberAttempts = 1;
        h.MaximumAttempts = 1;
        DeviceKeyApprovalStarted started = await h.BeginAsync();
        string id = started.ApprovalId;
        Assert.Contains("Milan", await h.PayloadAsync(id));
        await h.OpenAsync(id);
        Assert.Contains("Milan", await h.PayloadAsync(id));

        switch (how)
        {
            case "cancelled":
            case "notMe":
                await h.Phone.RefuseDeviceKeyApprovalAsync(
                    id,
                    how == "notMe",
                    default
                );
                break;
            case "number":
                Assert.Equal(
                    "Authentication.ApprovalRefused",
                    await DeviceKeyApprovalHarness.CodeAsync(() =>
                        h.NumberAsync(id, started.Number == "10" ? "11" : "10")
                    )
                );
                break;
            case "signature":
                DeviceKeyChallenge refused = await h.NumberAsync(
                    id,
                    started.Number
                );
                Assert.Equal(
                    InvalidProof,
                    await DeviceKeyApprovalHarness.CodeAsync(() =>
                        h.SignAsync(refused, h.AndroidKey)
                    )
                );
                break;
            case "replaced":
                await h.BeginAsync();
                break;
            default:
                await h.SignAsync(await h.NumberAsync(id, started.Number));
                if (how == "redeemed")
                {
                    Assert.NotNull((await h.PollAsync(id)).Ticket);
                    Assert.Null(await h.RowAsync(id));
                }
                break;
        }

        string payload = await h.PayloadAsync(id);
        Assert.Contains("RequesterBindingHash", payload);
        Assert.DoesNotContain("Milan", payload);
        Assert.DoesNotContain("Latitude", payload);
    }

    private static Task<DeviceKeyApprovalHarness> CreateAsync() =>
        DeviceKeyApprovalHarness.CreateAsync();

    private static TaskCompletionSource NewSignal() =>
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class ScopedLocations(Task<ApproximateLocation?> answer)
        : IApproximateLocationResolver,
            IDisposable
    {
        public bool Disposed { get; private set; }

        public ValueTask<ApproximateLocation?> ResolveAsync(
            IPAddress address,
            CancellationToken cancellationToken
        ) => new(answer);

        public void Dispose() => Disposed = true;
    }
}

// A resolver that answers as the test says and records what it was asked.
internal sealed class FakeLocations(
    Func<CancellationToken, Task<ApproximateLocation?>> answer
) : IApproximateLocationResolver
{
    public List<IPAddress> Asked { get; } = [];

    public FakeLocations(ApproximateLocation? location)
        : this(_ => Task.FromResult(location)) { }

    public ValueTask<ApproximateLocation?> ResolveAsync(
        IPAddress address,
        CancellationToken cancellationToken
    )
    {
        Asked.Add(address);
        return new(answer(cancellationToken));
    }
}
