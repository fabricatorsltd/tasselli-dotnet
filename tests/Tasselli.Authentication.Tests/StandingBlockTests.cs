using System.Collections.Immutable;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Tasselli.Authentication.Access;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

public sealed class StandingBlockTests
{
    private const string ZoneCode = "Authentication.InvalidNetworkZone";

    [Fact]
    public void AnEmptySetBlocksNothing()
    {
        var set = StandingBlockSet.Create([], [], Options());

        Assert.Equal(0, set.Count);
        Assert.Equal(0, set.RangeCount);
        Assert.False(set.Contains(IPAddress.Parse("198.51.100.1")));
        Assert.Equal(Sha(""), set.Hash);
        Assert.Equal(0, StandingBlockSet.Empty.Count);
    }

    [Fact]
    public void LookupFindsEveryEdgeOfARangeAndNothingOutside()
    {
        StandingBlockSet set = Create(
            Block("a", "198.51.100.0/24"),
            Block("b", "2001:db8:1200:1::/64")
        );

        Assert.True(set.Contains(IPAddress.Parse("198.51.100.0")));
        Assert.True(set.Contains(IPAddress.Parse("198.51.100.255")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.99.255")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.101.0")));
        Assert.True(set.Contains(IPAddress.Parse("2001:db8:1200:1::")));
        Assert.True(
            set.Contains(IPAddress.Parse("2001:db8:1200:1:ffff:ffff:ffff:ffff"))
        );
        Assert.False(set.Contains(IPAddress.Parse("2001:db8:1200:2::")));
        Assert.False(
            set.Contains(IPAddress.Parse("2001:db8:1200::ffff:ffff:ffff:ffff"))
        );
        Assert.True(set.Contains(IPAddress.Parse("::ffff:198.51.100.7")));
        Assert.False(set.Contains(null));
        Assert.False(set.Contains(IPAddress.Parse("2001:db8:1200:1::5%2")));
    }

    [Fact]
    public void OverlappingAndAdjacentRangesCoalesce()
    {
        StandingBlockSet set = Create(
            Block("a", "198.51.100.0/24"),
            Block("b", "198.51.101.0/24"),
            Block("c", "198.51.100.128/25"),
            Block("d", "198.51.103.0/24"),
            Block("e", "2001:db8:1200:1::/64"),
            Block("f", "2001:db8:1200:2::/64"),
            Block("g", "198.51.100.9")
        );

        Assert.Equal(7, set.Count);
        Assert.Equal(3, set.RangeCount);
        Assert.True(set.Contains(IPAddress.Parse("198.51.101.255")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.102.0")));
        Assert.True(set.Contains(IPAddress.Parse("198.51.103.200")));
        Assert.True(set.Contains(IPAddress.Parse("2001:db8:1200:2::9")));
    }

    [Fact]
    public void TheTopOfTheAddressSpaceDoesNotOverflowTheMerge()
    {
        StandingBlockSet set = Create(
            Block("a", "255.255.255.0/24"),
            Block("b", "255.255.254.0/24"),
            Block("c", "ffff:ffff:ffff:ffff::/64"),
            Block("d", "ffff:ffff:ffff:fffe::/64")
        );

        Assert.Equal(2, set.RangeCount);
        Assert.True(set.Contains(IPAddress.Parse("255.255.255.255")));
        Assert.True(set.Contains(IPAddress.Parse("255.255.254.0")));
        Assert.False(set.Contains(IPAddress.Parse("255.255.253.255")));
        Assert.True(
            set.Contains(
                IPAddress.Parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
            )
        );
        Assert.False(
            set.Contains(
                IPAddress.Parse("ffff:ffff:ffff:fffd:ffff:ffff:ffff:ffff")
            )
        );
    }

    [Fact]
    public void OneInvalidEntryFailsTheWholeSet()
    {
        StandingBlock[] valid =
        [
            Block("a", "198.51.100.0/24"),
            Block("b", "192.0.2.0/24"),
        ];

        void Refused(StandingBlock bad) =>
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    StandingBlockSet.Create([.. valid, bad], [], Options())
                ).Code
            );

        Refused(Block("c", "2001:db8:1200:1:2:3:4:5/128"));
        Refused(Block("c", "0.0.0.0/0"));
        Refused(Block("c", "198.51.0.0/15"));
        Refused(Block("c", "10.1.0.0/16"));
        Refused(Block("c", "nonsense"));
        Refused(Block("a", "203.0.113.0/24"));
        Refused(Block("C", "203.0.113.0/24"));
        Refused(Block("c", "203.0.113.0/24") with { Reason = "" });
        Refused(Block("c", "203.0.113.0/24") with { Networks = [] });
        Assert.Equal(
            ZoneCode,
            Fails(() => StandingBlockSet.Create(default, [], Options())).Code
        );
    }

    [Fact]
    public void OverlapWithHostZonesBffPeersAndInfrastructureIsRefused()
    {
        AccessValidationOptions options = new()
        {
            BffPeers = ["192.0.2.0/24"],
            InfrastructureNetworks = ["203.0.113.0/24"],
        };
        ImmutableArray<NetworkZone> zones = [Zone("office", "198.51.100.0/24")];

        foreach (
            string network in new[]
            {
                "198.51.100.0/24",
                "198.51.0.0/16",
                "192.0.2.5",
                "203.0.113.0/25",
                "203.0.0.0/16",
            }
        )
        {
            Assert.Equal(
                ZoneCode,
                Fails(() =>
                    StandingBlockSet.Create(
                        [Block("a", network)],
                        zones,
                        options
                    )
                ).Code
            );
        }
        Assert.Equal(
            1,
            StandingBlockSet
                .Create([Block("a", "198.51.101.0/24")], zones, options)
                .Count
        );
    }

    [Fact]
    public void TenThousandMixedEntriesBuildWithinABudgetAndEveryEntryIsFound()
    {
        List<StandingBlock> blocks = [];
        for (int i = 0; i < 10_000; i++)
        {
            // Disjoint documentation-free space: IPv4 /24s under 20.x and IPv6 /64s under 2a00:1450.
            blocks.Add(
                i % 2 == 0
                    ? Block(
                        "b" + i,
                        $"{20 + i / 2 / 65536}.{i / 2 / 256 % 256}.{i / 2 % 256}.0/24"
                    )
                    : Block("b" + i, $"2a00:1450:{i / 2:x}::/64")
            );
        }
        // Adjacent /24s coalesce; add a duplicate network under another id.
        blocks.Add(Block("dup", "20.0.0.0/24"));

        var timer = Stopwatch.StartNew();
        var set = StandingBlockSet.Create([.. blocks], [], Options());
        timer.Stop();

        // A generous budget: the design target is about 20 ms, a loaded laptop may be ten times slower.
        Assert.True(
            timer.Elapsed < TimeSpan.FromSeconds(5),
            $"Built in {timer.Elapsed}."
        );
        Assert.True(set.BuildTime < TimeSpan.FromSeconds(5));
        Assert.Equal(10_001, set.Count);
        Assert.True(set.RangeCount < 10_000);
        for (int i = 0; i < 10_000; i += 7)
        {
            string inside =
                i % 2 == 0
                    ? $"{20 + i / 2 / 65536}.{i / 2 / 256 % 256}.{i / 2 % 256}.77"
                    : $"2a00:1450:{i / 2:x}::77";
            Assert.True(set.Contains(IPAddress.Parse(inside)), inside);
        }
        Assert.False(set.Contains(IPAddress.Parse("21.0.0.1")));
        Assert.False(set.Contains(IPAddress.Parse("2a00:1451::1")));
        Assert.False(set.Contains(IPAddress.Parse("8.8.8.8")));
    }

    [Fact]
    public void TheHashIsTheSha256OfTheCanonicalSortedNetworks()
    {
        StandingBlockSet set = Create(
            Block("z", "2001:db8:1200:1::/64"),
            Block("a", "198.51.100.0/24"),
            Block("m", "192.0.2.7")
        );

        Assert.Equal(
            Sha("192.0.2.7/32\n198.51.100.0/24\n2001:db8:1200:1::/64\n"),
            set.Hash
        );
        Assert.Equal(64, set.Hash.Length);
        Assert.All(set.Hash, c =>
            Assert.True(c is >= '0' and <= '9' or >= 'a' and <= 'f')
        );
    }

    [Fact]
    public void ASharedBaseAddressSortsTheShorterPrefixFirst()
    {
        StandingBlockSet set = Create(
            Block("narrow", "192.0.2.0/25"),
            Block("wide", "192.0.2.0/24")
        );

        Assert.Equal(
            "357b0deadb553fe910bffd443504277bac4ef3698f0bd24b9d215d4641ec5c9a",
            set.Hash
        );
        Assert.Equal(Sha("192.0.2.0/24\n192.0.2.0/25\n"), set.Hash);
        Assert.Equal(1, set.RangeCount);
    }

    [Fact]
    public void TheHashIsStableAcrossOrderAndRewordingAndChangesWithTheList()
    {
        string hash = Create(
            Block("a", "198.51.100.0/24"),
            Block("b", "192.0.2.0/24")
        ).Hash;

        Assert.Equal(
            hash,
            Create(
                Block("b", "192.0.2.0/24"),
                Block("a", "198.51.100.0/24")
            ).Hash
        );
        Assert.Equal(
            hash,
            Create(
                Block("x", "192.0.2.0/24") with
                {
                    Reason = "other",
                },
                Block("y", "198.51.100.0/24")
            ).Hash
        );
        Assert.Equal(
            hash,
            Create(
                Block("a", "198.51.100.0/24"),
                Block("b", "192.0.2.0/24"),
                Block("c", "192.0.2.0/24")
            ).Hash
        );
        Assert.NotEqual(hash, Create(Block("a", "198.51.100.0/24")).Hash);
        Assert.NotEqual(
            hash,
            Create(
                Block("a", "198.51.100.0/24"),
                Block("b", "192.0.2.0/25")
            ).Hash
        );
        Assert.NotEqual(
            hash,
            Create(
                Block("a", "198.51.100.0/24"),
                Block("b", "192.0.2.0/24"),
                Block("c", "203.0.113.0/24")
            ).Hash
        );
        Assert.NotEqual(
            hash,
            Create(
                Block("a", "198.51.100.0/24"),
                Block("b", "192.0.3.0/24")
            ).Hash
        );
    }

    [Fact]
    public async Task AStandingHitIsReportedUnderTheSingleIdStanding()
    {
        AccessPolicySnapshot snapshot = Snapshot(
            null,
            null,
            [Block("first", "198.51.100.0/24"), Block("second", "192.0.2.0/24")]
        );

        AccessDecision one = await new AccessPolicyEvaluator(
            snapshot
        ).EvaluateAsync(
            Request(AccessPoint.Anonymous, "198.51.100.1", subject: false),
            default
        );
        AccessDecision two = await new AccessPolicyEvaluator(
            snapshot
        ).EvaluateAsync(
            Request(AccessPoint.Anonymous, "192.0.2.1", subject: false),
            default
        );

        Assert.Equal("b:standing", one.ZoneId);
        Assert.Equal("b:standing", two.ZoneId);
        Assert.Equal(
            "standing",
            snapshot.Blocks.Match(IPAddress.Parse("192.0.2.1"), Now).BlockId
        );
        Assert.Equal(StandingBlockSet.BlockId, "standing");
    }

    [Fact]
    public void AReasonMustBePlainTextAndAnEntryHoldsUpToSixtyFourNetworks()
    {
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                Create(Block("a", "198.51.100.0/24") with { Reason = " " })
            ).Code
        );
        Assert.Equal(
            ZoneCode,
            Fails(() =>
                Create(Block("a", "198.51.100.0/24") with { Reason = "a\nb" })
            ).Code
        );

        StandingBlockSet full = Create(
            new StandingBlock(
                "a",
                "reason",
                [.. Enumerable.Range(0, 64).Select(i => $"198.51.100.{i}")]
            )
        );

        Assert.Equal(1, full.RangeCount);
        Assert.True(full.Contains(IPAddress.Parse("198.51.100.63")));
        Assert.False(full.Contains(IPAddress.Parse("198.51.100.64")));
    }

    [Fact]
    public void AnAddressAtTheEndOfARangeMergesIntoIt()
    {
        StandingBlockSet set = Create(
            Block("a", "198.51.100.0/24"),
            Block("b", "198.51.100.255")
        );

        Assert.Equal(1, set.RangeCount);
    }

    [Fact]
    public void DisjointIpv6RangesStaySeparate()
    {
        StandingBlockSet set = Create(
            Block("a", "2001:db8:1200:1::/64"),
            Block("b", "2001:db8:1200:3::/64")
        );

        Assert.Equal(2, set.RangeCount);
        Assert.True(set.Contains(IPAddress.Parse("2001:db8:1200:1::1")));
        Assert.True(set.Contains(IPAddress.Parse("2001:db8:1200:3::1")));
        Assert.False(set.Contains(IPAddress.Parse("2001:db8:1200:2::1")));
    }

    [Fact]
    public void EntriesInAnyOrderSortByFamilyThenStartThenWidth()
    {
        StandingBlockSet set = Create(
            Block("a", "2001:db8:1200:1::/64"),
            Block("b", "198.51.100.0/25"),
            Block("c", "198.51.103.0/24"),
            Block("d", "198.51.100.9"),
            Block("e", "198.51.101.0/24"),
            Block("f", "198.51.100.0/24")
        );

        Assert.Equal(3, set.RangeCount);
        Assert.Equal(
            Sha(
                "198.51.100.0/24\n198.51.100.0/25\n198.51.100.9/32\n"
                    + "198.51.101.0/24\n198.51.103.0/24\n2001:db8:1200:1::/64\n"
            ),
            set.Hash
        );
        foreach (
            string inside in new[]
            {
                "198.51.100.0",
                "198.51.100.9",
                "198.51.101.255",
                "198.51.103.0",
                "198.51.103.255",
                "2001:db8:1200:1::",
            }
        )
        {
            Assert.True(set.Contains(IPAddress.Parse(inside)));
        }
        Assert.False(set.Contains(IPAddress.Parse("198.51.102.0")));
        Assert.False(set.Contains(IPAddress.Parse("198.51.104.0")));
    }

    private static StandingBlock Block(string id, string network) =>
        new(id, "reason", [network]);

    private static StandingBlockSet Create(params StandingBlock[] blocks) =>
        StandingBlockSet.Create([.. blocks], [], Options());

    private static string Sha(string text) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
}
