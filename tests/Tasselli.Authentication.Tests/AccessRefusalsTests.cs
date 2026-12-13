using System.Globalization;
using System.Net;
using Tasselli.Application.Security.Detection;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The hourly refusal counts and the block and country signals of one node.
public sealed class AccessRefusalsTests
{
    private static readonly DateTimeOffset MidHour = Now.AddMinutes(30);

    [Fact]
    public void RefusalsAreCountedPerBlockAndCountryAndClosedWithTheHour()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null)
        {
            CaptureSources = true,
        };

        refusals.Refuse(Block("scanner"), "ip:203.0.113.7");
        refusals.Refuse(Block("scanner"), "ip:203.0.113.7");
        refusals.Refuse(Block("scanner"), "ip:203.0.113.8");
        refusals.Refuse(Block("standing"), "ip:198.51.100.1");
        refusals.Refuse(HostCountry("IT"), "ip:203.0.113.9");
        refusals.Refuse(HostCountry("unknown"), null);

        Assert.Empty(refusals.TakeClosed(MidHour));
        clock.Now = Now.AddHours(1).AddSeconds(5);
        IReadOnlyList<RefusedHour> closed = refusals.TakeClosed(clock.Now);

        Assert.Equal(4, closed.Count);
        RefusedHour scanner = Assert.Single(closed, row =>
            row.BlockId == "scanner"
        );
        Assert.Null(scanner.Country);
        Assert.Equal(Now, scanner.Start);
        Assert.Equal(Now.AddHours(1), scanner.End);
        Assert.Equal(3, scanner.Hits);
        Assert.Equal(0, scanner.Overflow);
        Assert.Equal(
            new[]
            {
                new RefusedSource("ip:203.0.113.7", 2),
                new RefusedSource("ip:203.0.113.8", 1),
            },
            scanner.Sources.ToArray()
        );
        Assert.Contains(closed, row => row.BlockId == "standing");
        RefusedHour italy = Assert.Single(closed, row => row.Country == "IT");
        Assert.Null(italy.BlockId);
        Assert.Equal(1, italy.Hits);
        RefusedHour unknown = Assert.Single(closed, row =>
            row.Country == "unknown"
        );
        Assert.Empty(unknown.Sources);
        // A row is handed out once.
        Assert.Empty(refusals.TakeClosed(clock.Now));
    }

    [Fact]
    public void WithoutCaptureNoPartitionIsKept()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);

        refusals.Refuse(Block("scanner"), "ip:203.0.113.7");
        RefusedHour row = Assert.Single(refusals.TakeAll(MidHour));

        Assert.Equal(1, row.Hits);
        Assert.Empty(row.Sources);
        Assert.Equal(0, row.Overflow);
    }

    [Fact]
    public void OnlyAHostBlockOrCountryDenialWithoutAnUnavailablePolicyIsCounted()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);

        refusals.Refuse(AccessDecision.Allowed, "ip:1.1.1.1");
        refusals.Refuse(
            Block("scanner") with
            {
                Unavailable = true,
            },
            "ip:1.1.1.1"
        );
        refusals.Refuse(
            new AccessDecision(
                AccessOutcome.Deny,
                "office-only",
                "hq",
                AccessReason.OutsideZone,
                null
            ),
            "ip:1.1.1.1"
        );
        // A tenant country denial has a subject and its own evaluated row.
        refusals.Refuse(
            HostCountry("IT") with
            {
                CountryTenantId = "t1",
            },
            null
        );
        refusals.Refuse(
            Block("scanner") with
            {
                Outcome = AccessOutcome.RequireMultiFactor,
            },
            null
        );

        Assert.Empty(refusals.TakeAll(MidHour));
    }

    [Fact]
    public void ThePartitionsOfAKeyAreBoundedAndTheRestIsOverflow()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null)
        {
            CaptureSources = true,
        };
        int over = AccessRefusals.MaximumPartitionsPerKey + 50;
        for (int source = 0; source < over; source++)
        {
            refusals.Refuse(Block("scanner"), "ip:p" + source);
        }
        // A partition already held still counts after the bound.
        refusals.Refuse(Block("scanner"), "ip:p0");

        RefusedHour row = Assert.Single(refusals.TakeAll(MidHour));

        Assert.Equal(over + 1, row.Hits);
        Assert.Equal(50, row.Overflow);
        Assert.Equal(AccessRefusals.MaximumSources, row.Sources.Length);
        Assert.Equal(new RefusedSource("ip:p0", 2), row.Sources[0]);
    }

    [Fact]
    public void ThePartitionsOfANodeAreBoundedAcrossKeys()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null)
        {
            CaptureSources = true,
        };
        int perKey = AccessRefusals.MaximumPartitionsPerKey;
        int keys = AccessRefusals.MaximumPartitionsPerNode / perKey + 2;
        for (int key = 0; key < keys; key++)
        {
            for (int source = 0; source < perKey; source++)
            {
                refusals.Refuse(Block("b" + key), "ip:" + key + "." + source);
            }
        }

        IReadOnlyList<RefusedHour> rows = refusals.TakeAll(MidHour);

        long overflow = rows.Sum(row => row.Overflow);
        Assert.Equal(2L * perKey, overflow);
        Assert.Equal(keys, rows.Count);
        Assert.All(rows, row => Assert.Equal(perKey, row.Hits));
    }

    [Fact]
    public void TheKeysAreBoundedAndTheDroppedHitsAreCounted()
    {
        using var metrics = new AccessMetrics();
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);
        for (int key = 0; key < AccessRefusals.MaximumKeys + 3; key++)
        {
            refusals.Refuse(Block("b" + key), null);
        }

        IReadOnlyList<RefusedHour> rows = refusals.TakeAll(MidHour);

        Assert.Equal(AccessRefusals.MaximumKeys, rows.Count);
        Assert.Equal(
            3,
            metrics.Seen.Count(seen =>
                seen is ("tasselli.access.refusals.dropped", "reason=keys")
            )
        );
    }

    [Fact]
    public void TakeAllEndsTheOpenHourAtTheFlushInstantAndCountingGoesOn()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);
        refusals.Refuse(Block("scanner"), null);
        DateTimeOffset stop = MidHour.AddMinutes(5);

        RefusedHour first = Assert.Single(refusals.TakeAll(stop));

        Assert.Equal(Now, first.Start);
        Assert.Equal(stop, first.End);
        clock.Now = stop.AddMinutes(1);
        refusals.Refuse(Block("scanner"), null);
        RefusedHour second = Assert.Single(refusals.TakeAll(clock.Now));
        Assert.Equal(stop, second.Start);
        Assert.Equal(clock.Now, second.End);
    }

    [Fact]
    public void AClockThatMovesBackNeverWritesAnInvertedOrOverlappingRow()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);
        List<RefusedHour> rows = [];
        void Hit(DateTimeOffset at)
        {
            clock.Now = at;
            refusals.Refuse(Block("scanner"), null);
            rows.AddRange(refusals.TakeClosed(at));
        }

        Hit(MidHour);
        Hit(Now.AddMinutes(-10));
        Hit(Now.AddMinutes(5));
        Hit(Now.AddHours(1).AddMinutes(1));
        Hit(Now.AddMinutes(50));
        rows.AddRange(refusals.TakeAll(Now.AddMinutes(20)));
        clock.Now = Now.AddHours(1).AddMinutes(30);
        refusals.Refuse(Block("scanner"), null);
        rows.AddRange(refusals.TakeAll(clock.Now));

        Assert.Equal(6, rows.Sum(row => row.Hits));
        Assert.All(rows, row => Assert.True(row.Start <= row.End));
        RefusedHour[] ordered = [.. rows.OrderBy(row => row.Start)];
        for (int index = 1; index < ordered.Length; index++)
        {
            Assert.True(ordered[index].Start >= ordered[index - 1].End);
        }
        // A back step is read as the latest instant: no hour is opened
        // twice, so its signal is raised once.
        Assert.Equal(2, signals.Signals.Count);
    }

    [Fact]
    public void TruncatedPartitionsAreRankedAtTheStoredPrecision()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null)
        {
            CaptureSources = true,
            TruncateSources = true,
        };
        // Eleven addresses of one /24 with a hit each, ten other /24s with
        // two hits each: cut first, the /24 of eleven comes first.
        for (int n = 1; n <= 11; n++)
        {
            refusals.Refuse(Block("scanner"), "ip:203.0.113." + n);
        }
        for (int n = 1; n <= 10; n++)
        {
            refusals.Refuse(Block("scanner"), "ip:198.51." + n + ".1");
            refusals.Refuse(Block("scanner"), "ip:198.51." + n + ".1");
        }
        refusals.Refuse(Block("scanner"), "ip:2001:db8:1:2::/64");

        RefusedHour row = Assert.Single(refusals.TakeAll(MidHour));

        Assert.Equal(AccessRefusals.MaximumSources, row.Sources.Length);
        Assert.Equal(
            new RefusedSource("ip:203.0.113.0/24", 11),
            row.Sources[0]
        );
        Assert.All(row.Sources, source =>
            Assert.EndsWith("/24", source.Partition)
        );
        Assert.Equal(
            "ip:2001:db8:1::/48",
            AccessRefusals.Truncate("ip:2001:db8:1:2::/64")
        );
        Assert.Equal("anonymous", AccessRefusals.Truncate("anonymous"));
    }

    [Fact]
    public void RowsThatFailedComeBackAndTheOldestAreDroppedPastTheBound()
    {
        using var metrics = new AccessMetrics();
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);
        static RefusedHour Row(int n) =>
            new("b" + n, null, Now, Now.AddHours(1), 1, 0, []);
        List<RefusedHour> failed =
        [
            .. Enumerable
                .Range(0, AccessRefusals.MaximumPending + 4)
                .Select(Row),
        ];

        refusals.Restore(failed);
        IReadOnlyList<RefusedHour> kept = refusals.TakeClosed(MidHour);

        Assert.Equal(AccessRefusals.MaximumPending, kept.Count);
        Assert.Equal("b4", kept[0].BlockId);
        Assert.Single(metrics.Seen, seen =>
            seen is ("tasselli.access.refusals.dropped", "reason=pending")
        );
    }

    [Fact]
    public void ABlockSignalFiresOncePerBlockAndHourWithoutASourcePartition()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);

        refusals.Refuse(Block("scanner"), "ip:203.0.113.7");
        refusals.Refuse(Block("scanner"), "ip:203.0.113.8");
        refusals.Refuse(Block("other"), "ip:203.0.113.7");
        refusals.Observe(Block("scanner"));

        Assert.Equal(2, signals.Signals.Count);
        SecuritySignal signal = signals.Signals.First();
        Assert.Equal("tasselli.access.block.hit", signal.Rule);
        Assert.Equal(SecuritySeverity.Low, signal.Severity);
        Assert.Equal("b:scanner", signal.PlacementKey);
        Assert.Null(signal.SourcePartition);
        Assert.Null(signal.SubjectKey);
        Assert.Equal(
            ["b:other", "b:scanner"],
            signals
                .Signals.Select(s => s.PlacementKey!)
                .Order(StringComparer.Ordinal)
        );

        clock.Now = Now.AddHours(1).AddMinutes(1);
        refusals.Refuse(Block("scanner"), null);
        Assert.Equal(3, signals.Signals.Count);
    }

    [Fact]
    public void ACountrySignalIsPerCountryAndLevel()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);

        refusals.Refuse(HostCountry("IT"), null);
        refusals.Refuse(HostCountry("IT"), null);
        refusals.Observe(HostCountry("IT") with { CountryTenantId = "t-1" });
        refusals.Observe(HostCountry("IT") with { CountryTenantId = "t-1" });
        refusals.Observe(HostCountry("unknown"));

        Assert.Equal(
            ["country:IT:host", "country:IT:t-1", "country:unknown:host"],
            signals
                .Signals.Select(s => s.PlacementKey!)
                .Order(StringComparer.Ordinal)
        );
        Assert.All(signals.Signals, signal =>
        {
            Assert.Equal("tasselli.access.country.denied", signal.Rule);
            Assert.Equal(SecuritySeverity.Low, signal.Severity);
            Assert.Null(signal.SourcePartition);
        });
    }

    [Fact]
    public void NoSignalFollowsAnUnavailableOrNonDenyDecision()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);

        refusals.Observe(Block("scanner") with { Unavailable = true });
        refusals.Observe(HostCountry("unresolved") with { Unavailable = true });
        refusals.Observe(AccessDecision.Allowed);
        refusals.Observe(
            new AccessDecision(
                AccessOutcome.Deny,
                "r",
                "hq",
                AccessReason.OutsideZone,
                null
            )
        );

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public void AFullSignalQueueIsTriedAgainOnTheNextHit()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter { Full = true };
        var refusals = new AccessRefusals(clock, () => signals);

        refusals.Observe(Block("scanner"));
        Assert.Empty(signals.Signals);
        signals.Full = false;
        refusals.Observe(Block("scanner"));
        refusals.Observe(Block("scanner"));

        Assert.Single(signals.Signals);
    }

    [Fact]
    public void AWriterThatThrowsOrIsMissingNeverBreaksCounting()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () =>
            throw new InvalidOperationException("no writer")
        );

        refusals.Refuse(Block("scanner"), null);
        refusals.Observe(HostCountry("IT"));

        Assert.Equal(1, Assert.Single(refusals.TakeAll(MidHour)).Hits);
        var none = new AccessRefusals(clock, () => null);
        none.Refuse(Block("scanner"), null);
        Assert.Single(none.TakeAll(MidHour));
    }

    [Fact]
    public void TheSignalsOfAnHourAreBounded()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);

        for (int key = 0; key <= AccessRefusals.MaximumKeys; key++)
        {
            refusals.Observe(Block("b" + key));
        }

        Assert.Equal(AccessRefusals.MaximumKeys, signals.Signals.Count);
    }

    [Fact]
    public void AWriterThatThrowsIsTriedAgainOnTheNextHit()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        bool broken = true;
        var refusals = new AccessRefusals(clock, () =>
            broken ? throw new InvalidOperationException("down") : signals
        );

        refusals.Observe(Block("scanner"));
        broken = false;
        refusals.Observe(Block("scanner"));

        Assert.Single(signals.Signals);
    }

    [Fact]
    public void ADecisionWithoutABlockIdOrCountryIsCountedAsUnknown()
    {
        var clock = new ManualTime(MidHour);
        var signals = new RecordingSignalWriter();
        var refusals = new AccessRefusals(clock, () => signals);

        refusals.Refuse(
            new AccessDecision(
                AccessOutcome.Deny,
                null,
                "hq",
                AccessReason.Block,
                null
            ),
            null
        );
        refusals.Refuse(
            new AccessDecision(
                AccessOutcome.Deny,
                null,
                null,
                AccessReason.Country,
                null
            ),
            null
        );

        IReadOnlyList<RefusedHour> rows = refusals.TakeAll(MidHour);
        Assert.Equal(
            "unknown",
            Assert.Single(rows, row => row.BlockId is not null).BlockId
        );
        Assert.Equal(
            "unknown",
            Assert.Single(rows, row => row.Country is not null).Country
        );
        Assert.Equal(
            ["b:unknown", "country:unknown:host"],
            signals
                .Signals.Select(s => s.PlacementKey!)
                .Order(StringComparer.Ordinal)
        );
    }

    [Fact]
    public void TiedPartitionsAreKeptInOrdinalOrder()
    {
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null)
        {
            CaptureSources = true,
        };
        foreach (char letter in "kjihgfedcba")
        {
            refusals.Refuse(Block("scanner"), "ip:" + letter);
        }

        RefusedHour row = Assert.Single(refusals.TakeAll(MidHour));

        Assert.Equal(
            [
                "ip:a",
                "ip:b",
                "ip:c",
                "ip:d",
                "ip:e",
                "ip:f",
                "ip:g",
                "ip:h",
                "ip:i",
                "ip:j",
            ],
            row.Sources.Select(source => source.Partition)
        );
    }

    [Fact]
    public void OnlyRowsThatAreDroppedAreCounted()
    {
        using var metrics = new AccessMetrics();
        var clock = new ManualTime(MidHour);
        var refusals = new AccessRefusals(clock, () => null);
        refusals.Refuse(Block("scanner"), null);

        refusals.Restore([
            new RefusedHour("old", null, Now, Now.AddHours(1), 1, 0, []),
        ]);
        clock.Now = Now.AddHours(1).AddMinutes(1);
        Assert.Equal(2, refusals.TakeClosed(clock.Now).Count);
        Assert.DoesNotContain(metrics.Seen, seen =>
            seen.Name == "tasselli.access.refusals.dropped"
        );

        // A full queue loses its oldest row when an hour closes.
        refusals.Restore([
            .. Enumerable
                .Range(0, AccessRefusals.MaximumPending)
                .Select(n => new RefusedHour(
                    "b" + n,
                    null,
                    Now,
                    Now.AddHours(1),
                    1,
                    0,
                    []
                )),
        ]);
        refusals.Refuse(Block("scanner"), null);
        clock.Now = Now.AddHours(2).AddMinutes(1);
        IReadOnlyList<RefusedHour> kept = refusals.TakeClosed(clock.Now);

        Assert.Equal(AccessRefusals.MaximumPending, kept.Count);
        Assert.Equal("b1", kept[0].BlockId);
        Assert.Equal(
            [("tasselli.access.refusals.dropped", "reason=pending")],
            metrics.Seen
        );
    }

    [Fact]
    public void OnlyAnIpPartitionThatParsesIsTruncated()
    {
        Assert.Equal(
            "id:203.0.113.7",
            AccessRefusals.Truncate("id:203.0.113.7")
        );
        Assert.Equal(
            "ip:not-an-address",
            AccessRefusals.Truncate("ip:not-an-address")
        );
        Assert.Equal("ip:/24", AccessRefusals.Truncate("ip:/24"));
        Assert.Equal(
            "ip:203.0.113.0/24",
            AccessRefusals.Truncate("ip:203.0.113.7")
        );
    }

    private static AccessDecision Block(string id) =>
        new(AccessOutcome.Deny, null, "b:" + id, AccessReason.Block, null);

    private static AccessDecision HostCountry(string code) =>
        new(AccessOutcome.Deny, null, null, AccessReason.Country, null)
        {
            Country = code,
        };
}

// The address rules over their 10-minute windows.
public sealed class AccessAddressWatchTests
{
    [Fact]
    public void AShareOfUnknownAddressesAboveFivePercentRaisesTheRuleOnce()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        for (int request = 0; request < 100; request++)
        {
            watch.Request(counted: true, unknownAddress: request < 6);
        }
        Assert.Empty(signals.Signals);
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.address.unknown", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Null(signal.SourcePartition);
        clock.Now = Now.AddMinutes(25);
        watch.Tick(clock.Now);
        Assert.Single(signals.Signals);
    }

    [Fact]
    public void AClockThatMovesBackNeverReopensOrClosesAWindowEarly()
    {
        var clock = new ManualTime(Now.AddMinutes(12));
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        for (int request = 0; request < 15; request++)
        {
            watch.Request(counted: true, unknownAddress: true);
        }

        // Back into the window before: ignored, the counts go on.
        clock.Now = Now.AddMinutes(5);
        watch.Tick(clock.Now);
        for (int request = 0; request < 15; request++)
        {
            watch.Request(counted: true, unknownAddress: true);
        }
        Assert.Empty(signals.Signals);

        clock.Now = Now.AddMinutes(21);
        watch.Tick(clock.Now);
        Assert.Single(signals.Signals);
        Assert.Contains("30 of 30", Assert.Single(signals.Signals).Detail);
    }

    [Fact]
    public void ABffPeerThatCarriesMostSubjectsIsExpected()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(
            clock,
            () => signals,
            AccessNetworkSet.Create(["203.0.113.0/28"])
        );
        for (int subject = 0; subject < 30; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.5"),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public void TheAddressEntriesOfAWindowAreBoundedInAll()
    {
        var clock = new ManualTime(Now);
        var watch = new AccessAddressWatch(clock, () => null);
        int perAddress =
            AccessAddressWatch.MaximumEntries
            / AccessAddressWatch.MaximumAddresses;
        for (
            int address = 0;
            address < AccessAddressWatch.MaximumAddresses;
            address++
        )
        {
            var ip = IPAddress.Parse(
                "10.1." + address / 256 + "." + address % 256
            );
            for (int subject = 0; subject <= perAddress; subject++)
            {
                watch.ObserveSubject(ip, null, "s" + subject);
            }
        }

        Assert.Equal(AccessAddressWatch.MaximumEntries, watch.Entries);
    }

    [Fact]
    public void FivePercentAFewRequestsAndUncountedRequestsRaiseNothing()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        for (int request = 0; request < 100; request++)
        {
            watch.Request(counted: true, unknownAddress: request < 5);
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);
        // Under the floor, whatever the share.
        for (int request = 0; request < 19; request++)
        {
            watch.Request(counted: true, unknownAddress: true);
        }
        clock.Now = Now.AddMinutes(22);
        watch.Tick(clock.Now);
        // Requests that the rule leaves out never count.
        for (int request = 0; request < 100; request++)
        {
            watch.Request(counted: false, unknownAddress: true);
        }
        clock.Now = Now.AddMinutes(33);
        watch.Tick(clock.Now);

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public void OneAddressOutsideTheHostZonesWithMostSubjectsRaisesTheRule()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        var proxy = IPAddress.Parse("203.0.113.50");

        for (int subject = 0; subject < 30; subject++)
        {
            watch.ObserveSubject(proxy, null, "s" + subject);
        }
        for (int subject = 30; subject < 40; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("198.51.100." + subject),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.address.dominant", signal.Rule);
        Assert.Equal(SecuritySeverity.High, signal.Severity);
        Assert.Equal("ip:203.0.113.50", signal.SourcePartition);
        Assert.DoesNotContain("203.0.113", signal.Detail);
    }

    [Fact]
    public void ADominantAddressInsideAHostZoneOrWithFewSubjectsIsExpected()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        var office = IPAddress.Parse("198.51.100.5");
        for (int subject = 0; subject < 40; subject++)
        {
            watch.ObserveSubject(office, "hq", "s" + subject);
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);
        for (int subject = 0; subject < 19; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(22);
        watch.Tick(clock.Now);
        // Exactly half is not more than half.
        for (int subject = 0; subject < 20; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "s" + subject
            );
            watch.ObserveSubject(null, null, "n" + subject);
        }
        clock.Now = Now.AddMinutes(33);
        watch.Tick(clock.Now);

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public void TheUnknownRuleNamesItsCountsAndStartsAtTheFloor()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        for (
            int request = 0;
            request < AccessAddressWatch.MinimumRequests;
            request++
        )
        {
            watch.Request(counted: true, unknownAddress: request < 2);
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Equal(
            "2 of 20 requests had no access address.",
            Assert.Single(signals.Signals).Detail
        );
    }

    [Fact]
    public void TheFirstWindowOfTheClockIsEvaluatedToo()
    {
        var start = new DateTimeOffset(0, TimeSpan.Zero);
        var clock = new ManualTime(start);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        for (int request = 0; request < 30; request++)
        {
            watch.Request(counted: true, unknownAddress: true);
        }
        clock.Now = start.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Equal(
            "tasselli.access.address.unknown",
            Assert.Single(signals.Signals).Rule
        );
    }

    [Fact]
    public void AClosedWindowLeavesNoCountsBehind()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        // Nothing to raise: too few requests, no dominant address.
        for (int request = 0; request < 10; request++)
        {
            watch.Request(counted: true, unknownAddress: true);
        }
        for (int subject = 0; subject < 30; subject++)
        {
            watch.ObserveSubject(null, null, "n" + subject);
        }
        for (int subject = 0; subject < 15; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("198.51.100.7"),
                null,
                "q" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);
        Assert.Empty(signals.Signals);

        // Exactly the floor of subjects, all from one address.
        for (int request = 0; request < 20; request++)
        {
            watch.Request(counted: true, unknownAddress: false);
        }
        for (
            int subject = 0;
            subject < AccessAddressWatch.MinimumSubjects;
            subject++
        )
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "p" + subject
            );
        }
        clock.Now = Now.AddMinutes(22);
        watch.Tick(clock.Now);

        // Subjects without an address: no address left from before.
        for (int subject = 0; subject < 20; subject++)
        {
            watch.ObserveSubject(null, null, "m" + subject);
        }
        clock.Now = Now.AddMinutes(33);
        watch.Tick(clock.Now);

        SecuritySignal signal = Assert.Single(signals.Signals);
        Assert.Equal("tasselli.access.address.dominant", signal.Rule);
        Assert.Equal(
            "20 of 20 subjects came from one address outside every host zone.",
            signal.Detail
        );
    }

    [Fact]
    public void TheSubjectsOfAWindowAndOfAnAddressAreBounded()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);

        for (
            int subject = 0;
            subject <= AccessAddressWatch.MaximumSubjects;
            subject++
        )
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.StartsWith(
            "10000 of 10000 subjects",
            Assert.Single(signals.Signals).Detail
        );
    }

    [Fact]
    public void AnAddressPastTheBoundIsNotTracked()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        for (
            int address = 0;
            address < AccessAddressWatch.MaximumAddresses;
            address++
        )
        {
            watch.ObserveSubject(
                IPAddress.Parse("10.1." + address / 256 + "." + address % 256),
                null,
                "a" + address
            );
        }

        for (int subject = 0; subject < 2000; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Empty(signals.Signals);
    }

    [Fact]
    public void ATieBetweenAddressesNamesTheOrdinallyFirst()
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        for (int subject = 0; subject < 20; subject++)
        {
            watch.ObserveSubject(
                IPAddress.Parse("203.0.113.50"),
                null,
                "s" + subject
            );
            watch.ObserveSubject(
                IPAddress.Parse("198.51.100.1"),
                null,
                "s" + subject
            );
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Equal(
            "ip:198.51.100.1",
            Assert.Single(signals.Signals).SourcePartition
        );
    }

    [Theory]
    [InlineData("::ffff:203.0.113.", "ip:203.0.113.50")]
    [InlineData("2001:db8:1:2::", "ip:2001:db8:1:2::/64")]
    public void AnAddressIsPartitionedAsTheClientIpIs(
        string prefix,
        string partition
    )
    {
        var clock = new ManualTime(Now);
        var signals = new RecordingSignalWriter();
        var watch = new AccessAddressWatch(clock, () => signals);
        for (int subject = 0; subject < 20; subject++)
        {
            // One mapped IPv4 address, or twenty addresses of one /64.
            string address = prefix.StartsWith(
                "::ffff",
                StringComparison.Ordinal
            )
                ? prefix + "50"
                : prefix + (subject + 1).ToString(CultureInfo.InvariantCulture);
            watch.ObserveSubject(IPAddress.Parse(address), null, "s" + subject);
        }
        clock.Now = Now.AddMinutes(11);
        watch.Tick(clock.Now);

        Assert.Equal(partition, Assert.Single(signals.Signals).SourcePartition);
    }
}

public sealed class AccessZoneWideningTests
{
    [Theory]
    [InlineData("203.0.113.0/24", false)]
    [InlineData("203.0.113.0/25", false)]
    [InlineData("203.0.113.5", false)]
    [InlineData("203.0.112.0/23", true)]
    [InlineData("203.0.0.0/16", true)]
    [InlineData("2001:db8:1::/48", false)]
    [InlineData("2001:db8::/47", true)]
    public void AZoneThatStartsEmptyWidensPastOneSlash24OrSlash48(
        string network,
        bool widens
    ) => Assert.Equal(widens, AccessZoneWidening.Widens([], [network]));

    [Fact]
    public void OnlyTheAddedAddressSpaceCounts()
    {
        // Growing a /24 by one more /24 adds exactly one.
        Assert.False(
            AccessZoneWidening.Widens(
                ["203.0.113.0/24"],
                ["203.0.113.0/24", "203.0.114.0/24"]
            )
        );
        // Two more /24s are more than one.
        Assert.True(
            AccessZoneWidening.Widens(
                ["203.0.113.0/24"],
                ["203.0.113.0/24", "203.0.114.0/24", "203.0.115.0/24"]
            )
        );
        // Narrowing, reordering and repeating add nothing.
        Assert.False(
            AccessZoneWidening.Widens(
                ["203.0.112.0/22"],
                ["203.0.113.0/24", "203.0.113.0/24"]
            )
        );
        // Overlapping new entries are not counted twice.
        Assert.False(
            AccessZoneWidening.Widens([], ["203.0.113.0/24", "203.0.113.0/25"])
        );
        // The families are counted apart.
        Assert.False(
            AccessZoneWidening.Widens([], ["203.0.113.0/24", "2001:db8:1::/48"])
        );
    }

    [Fact]
    public void ANetworkWiderThanTheDefaultMinimumWidensUnlessAnOldNetworkCoversIt()
    {
        Assert.True(AccessZoneWidening.Widens([], ["10.0.0.0/15"]));
        Assert.True(AccessZoneWidening.Widens([], ["2001:db8::/40"]));
        // The same wide network that was there before is not a new use.
        Assert.False(
            AccessZoneWidening.Widens(["10.0.0.0/15"], ["10.0.0.0/15"])
        );
        Assert.False(
            AccessZoneWidening.Widens(["10.0.0.0/8"], ["10.0.0.0/15"])
        );
        Assert.True(
            AccessZoneWidening.Widens(["10.0.0.0/15"], ["11.0.0.0/15"])
        );
    }

    [Fact]
    public void TheWideClauseAloneIgnoresTheAddedSpace()
    {
        Assert.False(
            AccessZoneWidening.UsesWideNetwork(
                [],
                ["203.0.0.0/16", "198.51.0.0/16", "2001:db8::/48"]
            )
        );
        Assert.True(AccessZoneWidening.UsesWideNetwork([], ["10.0.0.0/15"]));
        Assert.True(AccessZoneWidening.UsesWideNetwork([], ["2001:db8::/47"]));
        Assert.False(
            AccessZoneWidening.UsesWideNetwork(["10.0.0.0/8"], ["10.0.0.0/15"])
        );
    }

    [Fact]
    public void TheCompactFormIsCanonicalAndKeepsTheWidestWhenCut()
    {
        Assert.Equal(
            "198.51.100.0/24,203.0.113.0/24",
            string.Join(
                ',',
                AccessZoneWidening.Compact(
                    [
                        "203.0.113.0/24",
                        "198.51.100.0/24",
                        "203.0.113.0/24",
                        "203.0.113.7",
                        "203.0.113.0/25",
                        "not-a-network",
                    ],
                    1000
                )
            )
        );
        // Room for one entry: the widest stays.
        Assert.Equal(
            "10.0.0.0/16",
            string.Join(
                ',',
                AccessZoneWidening.Compact(
                    ["203.0.113.0/24", "10.0.0.0/16"],
                    "10.0.0.0/16".Length + 3
                )
            )
        );
    }

    [Fact]
    public void EntriesThatDoNotParseAreIgnored()
    {
        Assert.False(AccessZoneWidening.Widens([], ["not-a-network"]));
        Assert.False(AccessZoneWidening.Widens(default, []));
    }

    [Fact]
    public void AnIpv6NetworkWiderThanASlash48WidensEvenWhenLittleIsAdded()
    {
        // Half of the /47 was there: only a /48 is added, but the /47 is
        // wider than the minimum.
        Assert.True(
            AccessZoneWidening.Widens(["2001:db8::/48"], ["2001:db8::/47"])
        );
        // Two /48s add more than one /48.
        Assert.True(
            AccessZoneWidening.Widens(
                [],
                ["2001:db8:1::/48", "2001:db8:2::/48"]
            )
        );
    }

    [Fact]
    public void DisjointAdditionsAddUpWithoutRoundingAndMergeOnASharedAddress()
    {
        Assert.False(
            AccessZoneWidening.Widens([], ["203.0.113.0/25", "198.51.100.0/25"])
        );
        Assert.False(
            AccessZoneWidening.Widens([], ["2001:db8::/49", "2001:db8:1::/49"])
        );
        // The single address is the last of the /24, so nothing is added.
        Assert.False(
            AccessZoneWidening.Widens([], ["203.0.113.0/24", "203.0.113.255"])
        );
        // A narrower entry first does not hide the wider one at its start.
        Assert.True(
            AccessZoneWidening.Widens([], ["203.0.112.0/25", "203.0.112.0/23"])
        );
    }

    [Fact]
    public void OnlyAnOldNetworkOfTheSameFamilyThatHoldsAllOfItCovers()
    {
        Assert.True(
            AccessZoneWidening.UsesWideNetwork(["10.0.0.0/15"], ["11.0.0.0/15"])
        );
        Assert.True(
            AccessZoneWidening.UsesWideNetwork(["12.0.0.0/8"], ["10.0.0.0/15"])
        );
    }

    [Fact]
    public void TheCompactFormKeepsTheWidestByHostBitsThenOrdinally()
    {
        static string Compact(string[] networks, int maximum) =>
            string.Join(',', AccessZoneWidening.Compact(networks, maximum));

        // A network that ends where a wider one ends is covered by it.
        Assert.Equal(
            "203.0.113.0/24",
            Compact(["203.0.113.0/24", "203.0.113.128/25"], 1000)
        );
        // The wider /16 goes first and leaves no room for the /24.
        Assert.Equal(
            "10.0.0.0/16",
            Compact(
                ["203.0.113.0/24", "10.0.0.0/16"],
                "203.0.113.0/24".Length + 3
            )
        );
        // An IPv6 /64 has more host bits than an IPv4 /16.
        Assert.Equal(
            "2001:db8::/64",
            Compact(
                ["10.0.0.0/16", "2001:db8::/64"],
                "2001:db8::/64".Length + 3
            )
        );
        // Equal width: the ordinally first stays.
        Assert.Equal(
            "198.51.100.0/24",
            Compact(
                ["203.0.113.0/24", "198.51.100.0/24"],
                "198.51.100.0/24".Length + 3
            )
        );
        // Each entry takes its quotes and comma too.
        Assert.Empty(
            AccessZoneWidening.Compact(
                ["10.0.0.0/16"],
                "10.0.0.0/16".Length + 2
            )
        );
    }
}

// A clock that moves only when a test says so.
internal sealed class ManualTime(DateTimeOffset start) : TimeProvider
{
    private long _ticks = start.UtcTicks;

    public DateTimeOffset Now
    {
        get => new(Interlocked.Read(ref _ticks), TimeSpan.Zero);
        set => Interlocked.Exchange(ref _ticks, value.UtcTicks);
    }

    public override DateTimeOffset GetUtcNow() => Now;
}
