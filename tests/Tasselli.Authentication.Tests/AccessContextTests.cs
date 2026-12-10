using System.Diagnostics.Metrics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.AspNetCore;
using Tasselli.Authentication.EntityFrameworkCore;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Integrations.Tests;

// The access context: client data of authentication events, an
// authentication security feature that needs no audit trail. The observer
// failure counter is process wide, so every test that throws from an access
// context observer lives here.
public sealed class AccessContextTests
{
    private const string Agent = "fixture-agent/1.0";
    private const string Address = "198.51.100.77";

    public static TheoryData<bool, bool, bool, bool> Captures =>
        new()
        {
            { true, false, false, false },
            { false, true, false, false },
            { false, false, true, false },
            { false, false, false, true },
            { true, true, true, true },
        };

    [Theory]
    [MemberData(nameof(Captures))]
    public async Task EachFieldIsKeptOnlyUnderItsOption(
        bool ip,
        bool agent,
        bool labels,
        bool location
    )
    {
        await using var f = new AccessContextFixture(configure: options =>
        {
            options.CaptureIpAddress = ip;
            options.CaptureUserAgent = agent;
            options.CaptureClientLabels = labels;
            options.CaptureLocation = location;
            options.LocationPrecision = AccessLocationPrecision.Exact;
        });
        await f.InitializeAsync();

        SessionGrant grant;
        using (f.BeginRequest(Address, Agent))
        {
            grant = await f.LoginAsync(f.FullInformation());
        }

        // The proof (Authentication.Verified) comes before the login
        // service adds labels and location, so it has server fields only.
        Assert.Equal(ip || agent ? 2 : 1, (await f.ContextRowsAsync()).Count);
        AuthenticationAccessContextRecord row = await f.ContextRowAsync(
            "Authentication.SessionCreated"
        );
        Assert.Equal(grant.Session.Id, row.SessionId);
        Assert.Equal(64, row.Commitment.Length);
        Assert.DoesNotContain(Address, row.ProtectedContext);
        SessionLoginInformation client = (await f.HistoryAsync())
            .Single(item => item.EventCode == "Authentication.SessionCreated")
            .Client!;
        Assert.Equal(ip ? Address : null, client.IpAddress);
        Assert.Equal(agent ? Agent : null, client.UserAgent);
        Assert.Equal(labels ? "test device" : null, client.DeviceName);
        Assert.Equal(labels ? "1.2.3" : null, client.ClientVersion);
        Assert.Equal(location ? 45.123456 : null, client.Location?.Latitude);
        Assert.Equal(
            location ? "consent-2026-01" : null,
            client.Location?.ConsentReference
        );
    }

    [Fact]
    public async Task NothingCapturedWritesTheEventWithoutAContextRow()
    {
        await using var f = new AccessContextFixture(configure: options =>
        {
            options.CaptureIpAddress = false;
            options.CaptureUserAgent = false;
            options.CaptureClientLabels = false;
            options.CaptureLocation = false;
        });
        await f.InitializeAsync();

        using (f.BeginRequest(Address, Agent))
        {
            await f.LoginAsync(f.FullInformation());
        }
        // Background work: no request scope, nothing captured.
        await f.LoginAsync(null);

        Assert.Empty(await f.ContextRowsAsync());
        Assert.Equal(
            2,
            await f.AuditCountAsync("Authentication.SessionCreated")
        );
    }

    [Fact]
    public async Task AnUnmappedTableWritesTheEventsOnly()
    {
        var clock = new StrongAuthenticationTests.TestClock();
        await using var plain =
            new StrongAuthenticationTests.AuthenticationFixture();
        await plain.InitializeAsync();
        var store =
            new EfStrongAuthenticationStore<StrongAuthenticationTests.AuthenticationContext>(
                plain.Factory,
                plain.StateProtector,
                new AccessContextAccessor(),
                Options.Create(AllOn()),
                [],
                clock
            );

        using (Begin(AllOn(), clock))
        {
            await store.RecordLoginFailureAsync(
                "cloud",
                plain.Subject,
                "Authentication.EmailLinkRejected",
                clock.GetUtcNow(),
                default
            );
        }

        await using StrongAuthenticationTests.AuthenticationContext context =
            plain.Factory.CreateDbContext();
        Assert.Equal(
            1,
            await context.Set<AuthenticationAuditRecord>().CountAsync()
        );
        Assert.Null(
            context.Model.FindEntityType(
                typeof(AuthenticationAccessContextRecord)
            )
        );
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            store.PruneAccessContextAsync(clock.GetUtcNow(), 10, default)
        );
    }

    [Fact]
    public async Task PruneAndErasureOnAnUnmappedTableNameTheConfiguration()
    {
        await using var plain =
            new StrongAuthenticationTests.AuthenticationFixture();
        await plain.InitializeAsync();
        DateTimeOffset now = plain.Clock.GetUtcNow();
        const string missing =
            "Apply AuthenticationAccessContextConfiguration to the context.";

        InvalidOperationException prune =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                plain.Store.PruneAccessContextAsync(now, 10, default)
            );
        InvalidOperationException erase =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                plain.Store.EraseAccessContextAsync(
                    plain.Subject,
                    null,
                    now,
                    default
                )
            );

        Assert.Equal(missing, prune.Message);
        Assert.Equal(missing, erase.Message);
    }

    [Fact]
    public async Task PruneRefusesABatchOutsideOneToAThousand()
    {
        await using AccessContextFixture f = await StartedAsync();
        using (f.BeginRequest(Address, Agent))
        {
            await f.FailAsync(f.Subject);
        }
        f.Clock.Advance(f.Options.Retention + TimeSpan.FromDays(1));

        foreach (int size in new[] { 0, 1001 })
        {
            await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
                f.Store.PruneAccessContextAsync(
                    f.Clock.GetUtcNow(),
                    size,
                    default
                )
            );
        }
        Assert.Single(await f.ContextRowsAsync());
    }

    [Fact]
    public async Task AContextEndingNowIsHiddenAndPrunedInBatchesOfOneToAThousand()
    {
        await using AccessContextFixture f = await StartedAsync();
        using (f.BeginRequest(Address, Agent))
        {
            await f.FailAsync(f.Subject);
            await f.FailAsync(f.Subject);
        }
        long end = (await f.ContextRowsAsync()).Max(row => row.ExpiresUtcTicks);
        f.Clock.Advance(
            TimeSpan.FromTicks(end - f.Clock.GetUtcNow().UtcTicks - 1)
        );
        IReadOnlyList<AccessHistoryItem> before = await f.HistoryAsync();

        f.Clock.Advance(TimeSpan.FromTicks(1));

        Assert.Equal(2, before.Count);
        Assert.All(before, item => Assert.NotNull(item.Client));
        Assert.All(await f.HistoryAsync(), item => Assert.Null(item.Client));
        Assert.Equal(
            1,
            await f.Store.PruneAccessContextAsync(
                f.Clock.GetUtcNow(),
                1,
                default
            )
        );
        Assert.Equal(
            1,
            await f.Store.PruneAccessContextAsync(
                f.Clock.GetUtcNow(),
                1000,
                default
            )
        );
        Assert.Empty(await f.ContextRowsAsync());
    }

    // The field limits keep a real payload far below the column; a
    // protector of another output size reaches it.
    [Theory]
    [InlineData(8192, 1)]
    [InlineData(8193, 0)]
    public async Task AProtectedContextOfExactlyTheColumnIsKept(
        int length,
        int rows
    )
    {
        await using AccessContextFixture f = await StartedAsync();
        var store = new EfStrongAuthenticationStore<AccessContextContext>(
            f.Factory,
            new SizedProtector(length),
            new AccessContextAccessor(),
            Options.Create(f.Options),
            [],
            f.Clock
        );

        using (f.BeginRequest(Address, Agent))
        {
            await store.RecordLoginFailureAsync(
                f.Subject.Authority,
                f.Subject,
                "Authentication.EmailLinkRejected",
                f.Clock.GetUtcNow(),
                default
            );
        }

        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.EmailLinkRejected")
        );
        Assert.Equal(rows, (await f.ContextRowsAsync()).Count);
    }

    [Fact]
    public async Task AContextRowWhoseCommitmentDisagreesIsRefused()
    {
        await using AccessContextFixture f = await StartedAsync();
        using (f.BeginRequest(Address, Agent))
        {
            await f.FailAsync(f.Subject);
        }
        Assert.Single(await f.ContextRowsAsync());
        await using (AccessContextContext context = f.Factory.CreateDbContext())
        {
            await context
                .Set<AuthenticationAccessContextRecord>()
                .ExecuteUpdateAsync(update =>
                    update.SetProperty(
                        row => row.Commitment,
                        new string('0', 64)
                    )
                );
        }

        InvalidOperationException error =
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.HistoryAsync()
            );
        Assert.Equal("Authentication state is invalid.", error.Message);
    }

    [Fact]
    public async Task TheContextRowCommitsWithItsEventOrNotAtAll()
    {
        await using var f = new AccessContextFixture();
        await f.InitializeAsync();
        f.Failure.Enabled = true;

        using (f.BeginRequest(Address, Agent))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.LoginAsync(f.FullInformation())
            );
        }

        // Both INSERTs ran; the commit failed. Only the proof, committed
        // before, keeps its event and its context row.
        Assert.True(f.Failure.Fired);
        Assert.Single(await f.ContextRowsAsync());
        await f.ContextRowAsync("Authentication.Verified");
        Assert.Equal(
            0,
            await f.AuditCountAsync("Authentication.SessionCreated")
        );
        f.Failure.Enabled = false;
        using (f.BeginRequest(Address, Agent))
        {
            await f.LoginAsync(f.FullInformation());
        }
        await f.ContextRowAsync("Authentication.SessionCreated");
    }

    [PostgresFact, Trait("Category", "Postgres")]
    public async Task PostgresContextRowsAreTransactionalAndPaged()
    {
        await using var f = new AccessContextFixture(postgres: true);
        await f.InitializeAsync();
        f.Failure.Enabled = true;
        using (f.BeginRequest(Address, Agent))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.LoginAsync(f.FullInformation())
            );
        }
        Assert.True(f.Failure.Fired);
        Assert.Single(await f.ContextRowsAsync());
        Assert.Equal(
            0,
            await f.AuditCountAsync("Authentication.SessionCreated")
        );
        f.Failure.Enabled = false;
        await using (AccessContextContext context = f.Factory.CreateDbContext())
        {
            await context
                .Set<AuthenticationAccessContextRecord>()
                .ExecuteDeleteAsync();
            await context.Set<AuthenticationAuditRecord>().ExecuteDeleteAsync();
        }

        await AssertPagingAsync(f);
    }

    [Fact]
    public async Task HistoryIsPagedNewestFirstAndNeverCrossesSubjects() =>
        await AssertPagingAsync(await StartedAsync());

    [Fact]
    public async Task HistoryRefusesMoreThanAHundredPerPageAndABadCursor()
    {
        await using AccessContextFixture f = await StartedAsync();
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() =>
            f.Store.ListAsync(f.Subject, new(Page(null, 101)), default)
        );
        await Assert.ThrowsAsync<StrongAuthenticationException>(() =>
            f.Store.ListAsync(
                f.Subject,
                new(Page("12.not-a-guid", 10)),
                default
            )
        );
    }

    [Fact]
    public async Task ExpiredContextIsHiddenThenPrunedAndTheEventStays()
    {
        await using var f = new AccessContextFixture(configure: options =>
        {
            options.CaptureIpAddress = true;
            options.Retention = TimeSpan.FromDays(1);
        });
        await f.InitializeAsync();
        using (f.BeginRequest(Address, null))
        {
            await f.LoginAsync(null);
        }
        AuthenticationAccessContextRecord row = await f.ContextRowAsync(
            "Authentication.SessionCreated"
        );
        Assert.Equal(
            row.OccurredUtcTicks + TimeSpan.FromDays(1).Ticks,
            row.ExpiresUtcTicks
        );
        Assert.All(await f.HistoryAsync(), item =>
            Assert.Equal(Address, item.Client!.IpAddress)
        );

        f.Clock.Advance(TimeSpan.FromDays(2));
        Assert.All(await f.HistoryAsync(), item => Assert.Null(item.Client));
        Assert.Equal(
            2,
            await f.Store.PruneAccessContextAsync(
                f.Clock.GetUtcNow(),
                100,
                default
            )
        );
        Assert.Empty(await f.ContextRowsAsync());
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.SessionCreated")
        );
    }

    [Fact]
    public async Task ErasureDeletesOneSubjectsContextAndIsItselfAnEvent()
    {
        await using AccessContextFixture f = await StartedAsync();
        using (f.BeginRequest(Address, Agent))
        {
            await f.FailAsync(f.Subject);
            await f.FailAsync(f.Subject);
            await f.FailAsync(f.Other);

            Assert.Equal(
                2,
                await f.Store.EraseAccessContextAsync(
                    f.Subject,
                    "staff:dpo",
                    f.Clock.GetUtcNow(),
                    default
                )
            );
        }

        AuthenticationAccessContextRecord left = Assert.Single(
            await f.ContextRowsAsync()
        );
        Assert.Equal(AuthenticationRules.SubjectKey(f.Other), left.AccountKey);
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.AccessContextErased")
        );
        IReadOnlyList<AccessHistoryItem> history = await f.HistoryAsync();
        Assert.Equal(3, history.Count);
        Assert.All(history, item => Assert.Null(item.Client));
        Assert.Equal(
            "staff:dpo",
            history
                .Single(item =>
                    item.EventCode == "Authentication.AccessContextErased"
                )
                .ActorKey
        );
    }

    [Fact]
    public async Task ObserversRunAfterTheCommitAndTheirFailuresAreCounted()
    {
        long failures = 0;
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, meter) =>
        {
            if (instrument.Name == "tasselli.access_context.observer_failures")
            {
                meter.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (_, value, _, _) => Interlocked.Add(ref failures, value)
        );
        listener.Start();
        var throwing = new AccessObserver { Throws = true };
        var recording = new AccessObserver();
        await using var f = new AccessContextFixture(
            observers: [throwing, recording]
        );
        await f.InitializeAsync();
        recording.Probe = async accessEvent =>
            Assert.True(await f.AuditExistsAsync(accessEvent.EventId));

        f.Failure.Enabled = true;
        using (f.BeginRequest(Address, Agent))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                f.LoginAsync(null)
            );
            Assert.True(f.Failure.Fired);
            // The proof committed and was reported; the failed commit was not.
            Assert.Equal(
                "Authentication.Verified",
                Assert.Single(recording.Events).EventCode
            );
            f.Failure.Enabled = false;
            await f.LoginAsync(null);
        }

        AccessContextEvent created = recording.Events.Single(item =>
            item.EventCode == "Authentication.SessionCreated"
        );
        Assert.Equal(Address, created.Client!.IpAddress);
        Assert.Equal(
            AuthenticationRules.SubjectKey(f.Subject),
            created.AccountKey
        );
        Assert.NotNull(created.SessionId);
        Assert.Equal(recording.Events.Count, throwing.Calls);
        Assert.True(Interlocked.Read(ref failures) >= throwing.Calls);
    }

    [Fact]
    public void LocationWithoutConsentIsRejected()
    {
        var clock = new StrongAuthenticationTests.TestClock();
        using IDisposable scope = Begin(AllOn(), clock, ip: null, agent: null);
        var location = new ClientReportedLocation(
            45,
            9,
            20,
            clock.GetUtcNow(),
            false
        );
        var accessor = new AccessContextAccessor();

        Assert.Equal(
            "Authentication.InvalidLoginInformation",
            Assert
                .Throws<StrongAuthenticationException>(() =>
                    accessor.AddClientReported(new(Location: location))
                )
                .Code
        );
        Assert.Throws<StrongAuthenticationException>(() =>
            accessor.AddClientReported(
                new(
                    Location: location with
                    {
                        ConsentReported = true,
                        ConsentReference = new string('c', 129),
                    }
                )
            )
        );
        Assert.Null(accessor.Current);
    }

    [Fact]
    public void ServerObservedFieldsNeverComeFromTheClientReportedPath()
    {
        var clock = new StrongAuthenticationTests.TestClock();
        using IDisposable scope = Begin(AllOn(), clock, ip: null, agent: null);
        var accessor = new AccessContextAccessor();

        accessor.AddClientReported(
            new("forged agent", "203.0.113.9", "test device", "1.2.3")
        );

        SessionLoginInformation current = accessor.Current!;
        Assert.Null(current.IpAddress);
        Assert.Null(current.UserAgent);
        Assert.Equal("test device", current.DeviceName);
    }

    [Fact]
    public void LocationIsRoundedAndItsAccuracyRaisedToTheRoundingError()
    {
        var reported = new ClientReportedLocation(
            45.123456,
            -0.004,
            5,
            DateTimeOffset.UnixEpoch,
            true
        );

        ClientReportedLocation rounded = AccessContextAccessor.Round(
            reported,
            2
        );

        Assert.Equal(45.12, rounded.Latitude);
        // -0.004 rounds to -0.0, stored as 0.0 so the commitment is stable.
        Assert.Equal(0L, BitConverter.DoubleToInt64Bits(rounded.Longitude));
        // 0.005 degrees on both axes at 111,320 m per degree: 787.15 m.
        Assert.Equal(788, rounded.AccuracyMeters);
        Assert.Equal(
            5000,
            AccessContextAccessor
                .Round(reported with { AccuracyMeters = 5000 }, 2)
                .AccuracyMeters
        );
        Assert.Equal(
            78_716,
            AccessContextAccessor.Round(reported, 0).AccuracyMeters
        );
        Assert.Equal(
            1,
            AccessContextAccessor
                .Round(reported with { AccuracyMeters = 0 }, 5)
                .AccuracyMeters
        );
        Assert.Equal(
            45.5,
            AccessContextAccessor
                .Round(reported with { Latitude = 45.45 }, 1)
                .Latitude
        );
    }

    [Theory]
    [InlineData("198.51.100.77", AccessIpPrecision.Full, "198.51.100.77")]
    [InlineData("198.51.100.77", AccessIpPrecision.Truncated, "198.51.100.0")]
    [InlineData(
        "::ffff:198.51.100.77",
        AccessIpPrecision.Full,
        "198.51.100.77"
    )]
    [InlineData(
        "::ffff:198.51.100.77",
        AccessIpPrecision.Truncated,
        "198.51.100.0"
    )]
    [InlineData(
        "2001:db8:1234:5678:9abc::1",
        AccessIpPrecision.Full,
        "2001:db8:1234:5678:9abc::1"
    )]
    [InlineData(
        "2001:db8:1234:5678:9abc::1",
        AccessIpPrecision.Truncated,
        "2001:db8:1234::"
    )]
    [InlineData("forged-host", AccessIpPrecision.Full, null)]
    public void IpAddressesAreParsedAndTruncated(
        string value,
        AccessIpPrecision precision,
        string? expected
    ) =>
        Assert.Equal(
            expected,
            AccessContextAccessor.IpAddress(value, precision)
        );

    [Fact]
    public void UserAgentsAreCutToTheLimitAndControlCharactersDropped()
    {
        Assert.Equal(
            512,
            AccessContextAccessor.UserAgent(new string('a', 900))!.Length
        );
        Assert.Null(AccessContextAccessor.UserAgent("bad\nagent"));
        Assert.Null(AccessContextAccessor.UserAgent("   "));
        // A cut between a surrogate pair drops the lone high surrogate.
        Assert.Equal(
            511,
            AccessContextAccessor
                .UserAgent(new string('a', 511) + "\U0001F600")!
                .Length
        );
    }

    [Fact]
    public void TheCommitmentTakesOnlyA32ByteSalt()
    {
        var client = new SessionLoginInformation(IpAddress: "198.51.100.0");

        foreach (int length in new[] { 0, 31, 33 })
        {
            Assert.Throws<ArgumentException>("salt", () =>
                AccessContextCommitment.Compute(new byte[length], client)
            );
        }
    }

    [Fact]
    public void TheCommitmentMatchesItsGoldenVector()
    {
        byte[] salt = [.. Enumerable.Range(0, 32).Select(value => (byte)value)];
        var client = new SessionLoginInformation(
            "agent/1.0",
            "198.51.100.0",
            "Pixel",
            "2.4.1",
            new(
                45.12,
                9.99,
                788,
                DateTimeOffset.FromUnixTimeSeconds(1_800_000_000),
                true
            )
            {
                ConsentReference = "consent-v3",
            }
        );

        // Computed independently from the encoding rules (design 5.2).
        Assert.Equal(
            "293f5196587d118e086eaf058fac2a0fcc4f5875f6e436120072b8e2f560f04d",
            AccessContextCommitment.Compute(salt, client)
        );
        Assert.Equal(
            "7d01b3bf4e0e808f84a5b18e2d9c2e753955241034f2b9858cc13b05971aa1f6",
            AccessContextCommitment.Compute(
                salt,
                new SessionLoginInformation(IpAddress: "198.51.100.0")
            )
        );
        Assert.Equal(
            AccessContextCommitment.Compute(
                salt,
                client with
                {
                    Location = client.Location! with { Longitude = 0d },
                }
            ),
            AccessContextCommitment.Compute(
                salt,
                client with
                {
                    Location = client.Location! with { Longitude = -0d },
                }
            )
        );
        Assert.NotEqual(
            AccessContextCommitment.Compute(salt, client),
            AccessContextCommitment.Compute(
                [.. salt.Select(value => (byte)(value + 1))],
                client
            )
        );
    }

    [Fact]
    public async Task TheLargestContextFitsItsColumn()
    {
        await using var f = new AccessContextFixture(configure: options =>
        {
            options.CaptureIpAddress = true;
            options.CaptureUserAgent = true;
            options.CaptureClientLabels = true;
            options.CaptureLocation = true;
            options.LocationPrecision = AccessLocationPrecision.Exact;
        });
        await f.InitializeAsync();
        using (
            f.BeginRequest(
                "2001:db8:1234:5678:9abc:def0:1234:5678",
                new string('\u00e9', 512)
            )
        )
        {
            await f.LoginAsync(
                new(
                    DeviceName: new string('\u00e9', 100),
                    ClientVersion: new string('\u00e9', 64),
                    Location: new(
                        -89.123456789012,
                        -179.123456789012,
                        99999.123456789,
                        f.Clock.GetUtcNow(),
                        true
                    )
                    {
                        ConsentReference = new string('\u00e9', 128),
                    }
                )
            );
        }

        AuthenticationAccessContextRecord row = await f.ContextRowAsync(
            "Authentication.SessionCreated"
        );
        Assert.InRange(row.ProtectedContext.Length, 1, 8192);
        Assert.All(await f.HistoryAsync(), item =>
            Assert.Equal(new string('\u00e9', 512), item.Client!.UserAgent)
        );
    }

    [Fact]
    public void TheTableTakesASchemaAndItsDesignedShape()
    {
        using var context = new SchemaContext(
            new DbContextOptionsBuilder<SchemaContext>()
                .UseNpgsql("Host=localhost;Database=unused")
                .Options
        );
        string script = context.Database.GenerateCreateScript();

        Assert.Contains(
            "CREATE TABLE identity.authentication_access_context",
            script,
            StringComparison.Ordinal
        );
        foreach (
            string column in new[]
            {
                "\"AuditId\" uuid NOT NULL",
                "\"AccountKey\" character varying(64)",
                "\"SessionId\" uuid,",
                "\"OccurredUtcTicks\" bigint NOT NULL",
                "\"ProtectedContext\" character varying(8192) NOT NULL",
                "\"Commitment\" character varying(64) NOT NULL",
                "\"ExpiresUtcTicks\" bigint NOT NULL",
            }
        )
        {
            Assert.Contains(column, script, StringComparison.Ordinal);
        }
        Assert.Contains(
            "(\"AccountKey\", \"OccurredUtcTicks\")",
            script,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "authentication_access_context (\"ExpiresUtcTicks\")",
            script,
            StringComparison.Ordinal
        );
        Assert.DoesNotContain("FOREIGN KEY", script, StringComparison.Ordinal);
    }

    [Fact]
    public void StoreConstructorsStayBinaryCompatible()
    {
        Type store = typeof(EfStrongAuthenticationStore<PasswordContext>);
        Assert.NotNull(
            store.GetConstructor([
                typeof(IDbContextFactory<PasswordContext>),
                typeof(IAuthenticationStateProtector),
            ])
        );
        Assert.NotNull(
            store.GetConstructor([
                typeof(IDbContextFactory<PasswordContext>),
                typeof(IAuthenticationStateProtector),
                typeof(IAccessContextAccessor),
                typeof(IOptions<AccessContextOptions>),
                typeof(IEnumerable<IAccessContextObserver>),
                typeof(TimeProvider),
            ])
        );
    }

    [Fact]
    public async Task AHostWithTheAccessContextAndNoAuditTrailResolvesEverything()
    {
        await using var f = new PasswordFixture(more: services =>
        {
            services.AddTasselliAccessContext(options =>
                options.CaptureIpAddress = true
            );
            services.AddTasselliAccessContextStore<PasswordContext>();
        });
        await f.InitializeAsync();
        IServiceProvider services = f.Services;

        Assert.IsType<EfStrongAuthenticationStore<PasswordContext>>(
            services.GetRequiredService<IAccessHistory>()
        );
        Assert.IsType<AccessContextAccessor>(
            services.GetRequiredService<IAccessContextAccessor>()
        );
        // The store resolved through DI takes the access context.
        using (
            Begin(
                services
                    .GetRequiredService<IOptions<AccessContextOptions>>()
                    .Value,
                f.Clock
            )
        )
        {
            await services
                .GetRequiredService<IStrongAuthenticationStore>()
                .RecordLoginFailureAsync(
                    "cloud",
                    f.Subject,
                    "Authentication.ExternalLoginRejected",
                    f.Clock.GetUtcNow(),
                    default
                );
        }
        Assert.Equal(
            1,
            await f.AuditCountAsync("Authentication.ExternalLoginRejected")
        );
        foreach (
            Type type in new[]
            {
                typeof(IAccessContextAccessor),
                typeof(AccessContextOptions),
                typeof(AccessContextMiddleware),
            }
        )
        {
            Assert.DoesNotContain(
                type.Assembly.GetReferencedAssemblies(),
                name =>
                    name.Name!.StartsWith(
                        "Tasselli.Auditing",
                        StringComparison.Ordinal
                    )
            );
        }
        // The EF store references only the pure chain library (design 3),
        // never the audit trail's EF or ASP.NET Core packages.
        Assert.DoesNotContain(
            typeof(AuthenticationAccessContextRecord).Assembly.GetReferencedAssemblies(),
            name =>
                name.Name!.StartsWith(
                    "Tasselli.Auditing.",
                    StringComparison.Ordinal
                )
        );
    }

    [Fact]
    public async Task InvalidOptionsFailAtStart()
    {
        var services = new ServiceCollection();
        services.AddTasselliAccessContext(options =>
            options.Retention = TimeSpan.FromDays(3651)
        );
        await using ServiceProvider provider = services.BuildServiceProvider();
        Assert.Throws<OptionsValidationException>(() =>
            provider.GetRequiredService<IOptions<AccessContextOptions>>().Value
        );
        Assert.False(
            new AccessContextOptions { LocationDecimalPlaces = 7 }.IsValid()
        );
        Assert.False(
            new AccessContextOptions
            {
                Retention = TimeSpan.FromHours(23),
            }.IsValid()
        );
        Assert.True(new AccessContextOptions().IsValid());
    }

    [Theory]
    [InlineData(0, 180, true)]
    [InlineData(6, 180, true)]
    [InlineData(-1, 180, false)]
    [InlineData(2, 1, true)]
    [InlineData(2, 3650, true)]
    [InlineData(2, 3651, false)]
    public void TheOptionBoundsAreValidAndOnePastIsNot(
        int places,
        int retentionDays,
        bool valid
    ) =>
        Assert.Equal(
            valid,
            new AccessContextOptions
            {
                LocationDecimalPlaces = places,
                Retention = TimeSpan.FromDays(retentionDays),
            }.IsValid()
        );

    [Fact]
    public async Task TheMiddlewareFillsServerFieldsAndTheScopeEndsWithTheRequest()
    {
        var release = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var leaked = new TaskCompletionSource<SessionLoginInformation?>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliAccessContext(options =>
        {
            options.CaptureIpAddress = true;
            options.CaptureUserAgent = true;
            options.IpPrecision = AccessIpPrecision.Truncated;
        });
        await using WebApplication app = builder.Build();
        app.Use(
            async (context, next) =>
            {
                context.Connection.RemoteIpAddress = IPAddress.Parse(
                    "::ffff:198.51.100.77"
                );
                await next(context);
                release.TrySetResult();
            }
        );
        app.UseTasselliAccessContext();
        app.MapGet("/context", (IAccessContextAccessor accessor) =>
        {
            // Fire-and-forget work that outlives the request.
            _ = Task.Run(async () =>
            {
                await release.Task;
                leaked.TrySetResult(accessor.Current);
            });
            return Results.Json(
                new
                {
                    ip = accessor.Current?.IpAddress,
                    agent = accessor.Current?.UserAgent,
                }
            );
        });
        await app.StartAsync();
        using HttpClient client = app.GetTestClient();
        client.DefaultRequestHeaders.UserAgent.ParseAdd("probe/1.0");

        JsonElement body = await client.GetFromJsonAsync<JsonElement>(
            "/context"
        );

        Assert.Equal("198.51.100.0", body.GetProperty("ip").GetString());
        Assert.Equal("probe/1.0", body.GetProperty("agent").GetString());
        Assert.Null(await leaked.Task.WaitAsync(TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public async Task TheMiddlewareNeedsTheRegistrationAndCapturesNothingByDefault()
    {
        WebApplicationBuilder plain = WebApplication.CreateBuilder();
        plain.WebHost.UseTestServer();
        await using (WebApplication app = plain.Build())
        {
            Assert.Contains(
                "AddTasselliAccessContext",
                Assert
                    .Throws<InvalidOperationException>(() =>
                        app.UseTasselliAccessContext()
                    )
                    .Message
            );
        }

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Services.AddTasselliAccessContext(_ => { });
        await using WebApplication off = builder.Build();
        off.UseTasselliAccessContext();
        off.MapGet("/context", (IAccessContextAccessor accessor) =>
            accessor.Current is null
        );
        await off.StartAsync();
        using HttpClient client = off.GetTestClient();
        Assert.True(await client.GetFromJsonAsync<bool>("/context"));
    }

    private static async Task AssertPagingAsync(AccessContextFixture f)
    {
        await using (f)
        {
            using (f.BeginRequest(Address, Agent))
            {
                // Same instant: the event id breaks the tie.
                for (int i = 0; i < 5; i++)
                {
                    await f.FailAsync(f.Subject);
                }
                await f.FailAsync(f.Other);
                f.Clock.Advance();
                await f.FailAsync(f.Subject);
            }

            List<AccessHistoryItem> seen = [];
            string? cursor = null;
            int pages = 0;
            do
            {
                CursorPage<AccessHistoryItem> page = await f.Store.ListAsync(
                    f.Subject,
                    new(Page(cursor, 2)),
                    default
                );
                Assert.InRange(page.Items.Count, 1, 2);
                seen.AddRange(page.Items);
                cursor = page.NextCursor;
                pages++;
            } while (cursor is not null);

            Assert.Equal(3, pages);
            Assert.Equal(
                6,
                seen.Select(item => item.EventId).Distinct().Count()
            );
            Assert.Equal(
                seen.OrderByDescending(item => item.OccurredAt)
                    .Select(item => item.OccurredAt),
                seen.Select(item => item.OccurredAt)
            );
            Assert.All(seen, item =>
                Assert.Equal(Address, item.Client!.IpAddress)
            );
            await using AccessContextContext context =
                f.Factory.CreateDbContext();
            Guid[] others = await context
                .Set<AuthenticationAuditRecord>()
                .Where(row =>
                    row.AccountKey == AuthenticationRules.SubjectKey(f.Other)
                )
                .Select(row => row.Id)
                .ToArrayAsync();
            Assert.Empty(seen.Select(item => item.EventId).Intersect(others));
        }
    }

    private static CursorRequest Page(string? after, int limit) =>
        (CursorRequest)
            PaginationParser
                .Parse(
                    new PaginationInput(After: after, Limit: limit),
                    new PaginationPolicy(
                        PaginationMode.Cursor,
                        PaginationModes.Cursor,
                        10,
                        200
                    )
                )
                .Value;

    private static async Task<AccessContextFixture> StartedAsync()
    {
        var f = new AccessContextFixture();
        await f.InitializeAsync();
        return f;
    }

    private static AccessContextOptions AllOn() =>
        new()
        {
            CaptureIpAddress = true,
            CaptureUserAgent = true,
            CaptureClientLabels = true,
            CaptureLocation = true,
        };

    private static IDisposable Begin(
        AccessContextOptions options,
        TimeProvider clock,
        string? ip = Address,
        string? agent = Agent
    ) => AccessContextAccessor.Begin(options, clock, ip, agent);

    private sealed class AccessObserver : IAccessContextObserver
    {
        public bool Throws { get; init; }
        public int Calls { get; private set; }
        public List<AccessContextEvent> Events { get; } = [];
        public Func<AccessContextEvent, Task>? Probe { get; set; }

        public async Task OnAccessAsync(
            AccessContextEvent accessEvent,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            if (Throws)
            {
                throw new InvalidOperationException("Observer failure.");
            }
            if (Probe is not null)
            {
                await Probe(accessEvent);
            }
            Events.Add(accessEvent);
        }
    }

    private sealed class SizedProtector(int length)
        : IAuthenticationStateProtector
    {
        public string Protect(string purpose, string plaintext) =>
            new('p', length);

        public string Unprotect(string purpose, string protectedValue) =>
            throw new NotSupportedException();
    }
}

internal sealed class SchemaContext(DbContextOptions<SchemaContext> options)
    : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder) =>
        modelBuilder.ApplyConfiguration(
            new AuthenticationAccessContextConfiguration("identity")
        );
}
