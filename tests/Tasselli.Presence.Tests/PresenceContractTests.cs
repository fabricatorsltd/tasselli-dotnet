using System.Collections.Immutable;
using Tasselli.Application.Presence;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Presence.Tests;

public sealed class PresenceContractTests
{
    private static readonly PresenceResource Order = new(
        "t-42",
        "c-7",
        "crm",
        "order",
        "8812"
    );

    private static readonly TimeSpan Tick = TimeSpan.FromTicks(1);

    private static readonly PresenceResource[] Malformed =
    [
        Order with
        {
            Tenant = "",
        },
        Order with
        {
            Tenant = "   ",
        },
        Order with
        {
            Company = new string('c', 201),
        },
        Order with
        {
            App = "a\u0001b",
        },
        Order with
        {
            ResourceType = "",
        },
        Order with
        {
            ResourceType = "Order",
        },
        Order with
        {
            ResourceType = "-order",
        },
        Order with
        {
            ResourceType = "order_line",
        },
        Order with
        {
            ResourceType = new string('o', 65),
        },
        Order with
        {
            ResourceId = "",
        },
        Order with
        {
            ResourceId = "88 12",
        },
        Order with
        {
            ResourceId = "88/12",
        },
        Order with
        {
            ResourceId = new string('1', 129),
        },
    ];

    public static TheoryData<string> OutOfBounds =>
        [
            nameof(PresenceOptions.EntryLifetime) + "-low",
            nameof(PresenceOptions.EntryLifetime) + "-high",
            nameof(PresenceOptions.EditingEntryLifetime) + "-low",
            nameof(PresenceOptions.EditingEntryLifetime) + "-high",
            nameof(PresenceOptions.BeatInterval) + "-low",
            nameof(PresenceOptions.BeatInterval) + "-high",
            nameof(PresenceOptions.MinimumWriteInterval) + "-low",
            nameof(PresenceOptions.MinimumWriteInterval) + "-high",
            nameof(PresenceOptions.MaximumResourcesPerSession) + "-low",
            nameof(PresenceOptions.MaximumResourcesPerSession) + "-high",
            nameof(PresenceOptions.MaximumViewers) + "-low",
            nameof(PresenceOptions.MaximumViewers) + "-high",
            nameof(PresenceOptions.SweepInterval) + "-low",
            nameof(PresenceOptions.SweepInterval) + "-high",
            nameof(PresenceOptions.AuthorizerTimeout) + "-low",
            nameof(PresenceOptions.AuthorizerTimeout) + "-high",
            nameof(PresenceOptions.NoticeTimeout) + "-low",
            nameof(PresenceOptions.NoticeTimeout) + "-high",
        ];

    [Fact]
    public void AResourceWithinTheRulesIsAccepted()
    {
        Assert.True(PresenceKeys.IsResource(Order));
        Assert.True(
            PresenceKeys.IsResource(
                new(
                    new string('t', 200),
                    "Société",
                    "a",
                    "0a.b-c" + new string('x', 58),
                    "A.z_0:9-" + new string('1', 120)
                )
            )
        );
        Assert.False(PresenceKeys.IsResource(null));
    }

    [Fact]
    public void AMalformedResourceIsRefused()
    {
        foreach (PresenceResource resource in Malformed)
        {
            Assert.False(PresenceKeys.IsResource(resource));
            Assert.Throws<ArgumentException>(() =>
                PresenceKeys.ResourceKey(resource)
            );
        }
    }

    [Fact]
    public void TheResourceKeyIsTheLengthPrefixedDigest()
    {
        Assert.Equal(
            "2461d0d265537280b4ca4ae45985dafff61a615b89695d8d3f03423a8f19aed6",
            PresenceKeys.ResourceKey(Order)
        );
        // Lengths are UTF-8 bytes, not characters.
        Assert.Equal(
            "b83870a1db62b4116675cce2c1572efd77ac245785ad6f9a4095f17049584e66",
            PresenceKeys.ResourceKey(new("tè", "c", "a", "x", "1"))
        );
    }

    [Fact]
    public void SegmentsThatWouldJoinAlikeGiveDifferentKeys()
    {
        string[] keys =
        [
            PresenceKeys.ResourceKey(new("ab", "c", "a", "x", "1")),
            PresenceKeys.ResourceKey(new("a", "bc", "a", "x", "1")),
            PresenceKeys.ResourceKey(new("a", "b", "ca", "x", "1")),
            PresenceKeys.ResourceKey(new("a", "b", "c", "ax", "1")),
            PresenceKeys.ResourceKey(new("a", "b", "c", "x", "a1")),
            PresenceKeys.ResourceKey(new("a:b", "c", "a", "x", "1")),
            PresenceKeys.ResourceKey(new("a", "b:c", "a", "x", "1")),
        ];
        Assert.Equal(
            keys.Length,
            keys.Distinct(StringComparer.Ordinal).Count()
        );
    }

    [Theory]
    [InlineData("0123456789abcdef", true)]
    [InlineData("AZaz09_-AZaz09_-", true)]
    [InlineData("0123456789abcde", false)]
    [InlineData("0123456789abcdef.", false)]
    [InlineData("0123456789abcdef 1", false)]
    [InlineData(null, false)]
    public void ClientIdsHold16To64UrlSafeCharacters(string? value, bool valid)
    {
        Assert.Equal(valid, PresenceKeys.IsClientId(value));
    }

    [Fact]
    public void AClientIdOf64IsTheLongest()
    {
        Assert.True(PresenceKeys.IsClientId(new string('a', 64)));
        Assert.False(PresenceKeys.IsClientId(new string('a', 65)));
    }

    [Fact]
    public void OnlyDefinedStatesAreAccepted()
    {
        Assert.True(PresenceKeys.IsState(PresenceState.Viewing));
        Assert.True(PresenceKeys.IsState(PresenceState.Editing));
        Assert.False(PresenceKeys.IsState((PresenceState)2));
        Assert.False(PresenceKeys.IsState((PresenceState)(-1)));
    }

    [Theory]
    [InlineData("shared", true)]
    [InlineData("agent.l2-eu", true)]
    [InlineData("", false)]
    [InlineData("Agent", false)]
    [InlineData("a:b", false)]
    [InlineData("a_b", false)]
    [InlineData(null, false)]
    public void GroupsHold1To32Characters(string? value, bool valid)
    {
        Assert.Equal(valid, PresenceKeys.IsGroup(value));
        Assert.True(PresenceKeys.IsGroup(new string('g', 32)));
        Assert.False(PresenceKeys.IsGroup(new string('g', 33)));
    }

    [Fact]
    public void AnAllowedAccessNeedsValidGroups()
    {
        Assert.True(PresenceKeys.IsAccess(PresenceAccess.Shared));
        Assert.True(PresenceKeys.IsAccess(PresenceAccess.Denied));
        Assert.True(PresenceKeys.IsAccess(new(false, "Not A Group", null!)));
        Assert.True(PresenceKeys.IsAccess(new(true, "customer", Groups())));
        Assert.True(
            PresenceKeys.IsAccess(
                new(true, "agent", Groups(Enumerable.Range(0, 16)))
            )
        );
        Assert.False(PresenceKeys.IsAccess(null));
        Assert.False(PresenceKeys.IsAccess(new(true, "", Groups())));
        Assert.False(PresenceKeys.IsAccess(new(true, "agent", null!)));
        Assert.False(
            PresenceKeys.IsAccess(new(true, "agent", Groups("Agent")))
        );
        Assert.False(
            PresenceKeys.IsAccess(
                new(true, "agent", Groups(Enumerable.Range(0, 17)))
            )
        );
    }

    [Fact]
    public void TheSharedAccessIsOneGroupSeeingItself()
    {
        Assert.True(PresenceAccess.Shared.Allowed);
        Assert.Equal("shared", PresenceAccess.Shared.Group);
        Assert.Equal(["shared"], PresenceAccess.Shared.VisibleGroups);
        Assert.False(PresenceAccess.Denied.Allowed);
        Assert.Empty(PresenceAccess.Denied.VisibleGroups);
    }

    [Fact]
    public void ACallerNeedsASubjectAndASession()
    {
        AuthenticationSubject subject = new(
            "https://id.example",
            Guid.NewGuid()
        );
        Assert.True(PresenceKeys.IsCaller(new(subject, Guid.NewGuid())));
        Assert.False(PresenceKeys.IsCaller(new(subject, Guid.Empty)));
        Assert.False(
            PresenceKeys.IsCaller(
                new(subject with { UserId = Guid.Empty }, Guid.NewGuid())
            )
        );
        Assert.False(
            PresenceKeys.IsCaller(
                new(
                    subject with
                    {
                        Authority = new string('a', 129),
                    },
                    Guid.NewGuid()
                )
            )
        );
        Assert.False(PresenceKeys.IsCaller(null));
    }

    [Fact]
    public void ErrorsMapToTheirClientErrors()
    {
        Assert.Equal(
            ErrorType.NotFound,
            new PresenceException(PresenceErrors.NotFound).ClientError!.Type
        );
        Assert.Equal(
            ErrorType.Failure,
            new PresenceException(PresenceErrors.InvalidInput).ClientError!.Type
        );
        Assert.Equal(
            ErrorType.Conflict,
            new PresenceException(PresenceErrors.TooManyResources)
                .ClientError!
                .Type
        );
        Assert.IsType<PresenceUnavailableError>(
            new PresenceException(PresenceErrors.Unavailable).ClientError
        );
        Assert.Null(new PresenceException(PresenceErrors.Denied).ClientError);
        Assert.Equal("Presence.Unavailable", PresenceErrors.Unavailable);
    }

    [Fact]
    public void HubGroupNamesHashTheKeyAndTheGroup()
    {
        string key = PresenceKeys.ResourceKey(Order);
        Assert.Equal(
            "tasselli-presence:bb3d81c76fb56e1cfde6e858b9acbe111420677b6e11a34219a8fbfe7500313f",
            PresenceRealtimeGroups.Name(key, "shared")
        );
        Assert.Equal(
            PresenceRealtimeGroups.Name(key, "agent"),
            PresenceRealtimeGroups.Name(Order, "agent")
        );
        Assert.NotEqual(
            PresenceRealtimeGroups.Name(key, "agent"),
            PresenceRealtimeGroups.Name(key, "customer")
        );
        Assert.Throws<ArgumentException>(() =>
            PresenceRealtimeGroups.Name(key.ToUpperInvariant(), "shared")
        );
        Assert.Throws<ArgumentException>(() =>
            PresenceRealtimeGroups.Name(key[1..], "shared")
        );
        Assert.Throws<ArgumentException>(() =>
            PresenceRealtimeGroups.Name(key, "a:b")
        );
    }

    [Fact]
    public void RecordsNeverPrintTheirIds()
    {
        AuthenticationSubject subject = new(
            "https://id.example",
            Guid.NewGuid()
        );
        object[] values =
        [
            Order,
            new PresenceScope("t", "c", "a"),
            new PresenceCaller(subject, Guid.NewGuid()),
            new PresenceEntry(
                subject,
                Guid.NewGuid(),
                "0123456789abcdef",
                PresenceState.Viewing,
                "shared",
                default,
                default,
                default
            ),
            new PresenceViewer(subject, PresenceState.Editing, false),
            new PresenceGroupKey(PresenceKeys.ResourceKey(Order), "shared"),
        ];
        foreach (object value in values)
        {
            string text = value.ToString()!;
            Assert.DoesNotContain("id.example", text, StringComparison.Ordinal);
            Assert.DoesNotContain("8812", text, StringComparison.Ordinal);
            Assert.DoesNotContain("t-42", text, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void DefaultOptionsAreValid()
    {
        Assert.True(new PresenceOptions().IsValid());
    }

    [Theory]
    [MemberData(nameof(OutOfBounds))]
    public void OptionsOutOfBoundsAreInvalid(string change)
    {
        PresenceOptions options = new();
        Action apply = change switch
        {
            "EntryLifetime-low" => () =>
                options.EntryLifetime = TimeSpan.FromSeconds(14),
            "EntryLifetime-high" => () =>
            {
                options.EntryLifetime = TimeSpan.FromMinutes(10) + Tick;
                options.EditingEntryLifetime = options.EntryLifetime;
            },
            "EditingEntryLifetime-low" => () =>
                options.EditingEntryLifetime = options.EntryLifetime - Tick,
            "EditingEntryLifetime-high" => () =>
                options.EditingEntryLifetime = TimeSpan.FromMinutes(5) + Tick,
            "BeatInterval-low" => () =>
                options.BeatInterval = TimeSpan.FromSeconds(5) - Tick,
            "BeatInterval-high" => () =>
                options.BeatInterval = options.EntryLifetime / 2 + Tick,
            "MinimumWriteInterval-low" => () =>
                options.MinimumWriteInterval = TimeSpan.FromSeconds(1) - Tick,
            "MinimumWriteInterval-high" => () =>
                options.MinimumWriteInterval = options.BeatInterval + Tick,
            "MaximumResourcesPerSession-low" => () =>
                options.MaximumResourcesPerSession = 0,
            "MaximumResourcesPerSession-high" => () =>
                options.MaximumResourcesPerSession = 201,
            "MaximumViewers-low" => () => options.MaximumViewers = 0,
            "MaximumViewers-high" => () => options.MaximumViewers = 201,
            "SweepInterval-low" => () =>
                options.SweepInterval = TimeSpan.FromSeconds(1) - Tick,
            "SweepInterval-high" => () =>
                options.SweepInterval = TimeSpan.FromMinutes(5) + Tick,
            "AuthorizerTimeout-low" => () =>
                options.AuthorizerTimeout = TimeSpan.FromSeconds(1) - Tick,
            "AuthorizerTimeout-high" => () =>
                options.AuthorizerTimeout = TimeSpan.FromSeconds(30) + Tick,
            "NoticeTimeout-low" => () =>
                options.NoticeTimeout = TimeSpan.FromMilliseconds(100) - Tick,
            _ => () => options.NoticeTimeout = TimeSpan.FromSeconds(10) + Tick,
        };
        apply();
        Assert.False(options.IsValid());
    }

    [Fact]
    public void OptionsAtTheirBoundsAreValid()
    {
        Assert.True(
            new PresenceOptions
            {
                EntryLifetime = TimeSpan.FromSeconds(15),
                EditingEntryLifetime = TimeSpan.FromSeconds(15),
                BeatInterval = TimeSpan.FromSeconds(7.5),
                MinimumWriteInterval = TimeSpan.FromSeconds(1),
                MaximumResourcesPerSession = 1,
                MaximumViewers = 1,
                SweepInterval = TimeSpan.FromSeconds(1),
                AuthorizerTimeout = TimeSpan.FromSeconds(1),
                NoticeTimeout = TimeSpan.FromMilliseconds(100),
            }.IsValid()
        );
        Assert.True(
            new PresenceOptions
            {
                EntryLifetime = TimeSpan.FromMinutes(10),
                EditingEntryLifetime = TimeSpan.FromMinutes(10),
                BeatInterval = TimeSpan.FromMinutes(5),
                MinimumWriteInterval = TimeSpan.FromMinutes(5),
                MaximumResourcesPerSession = 200,
                MaximumViewers = 200,
                SweepInterval = TimeSpan.FromMinutes(5),
                AuthorizerTimeout = TimeSpan.FromSeconds(30),
                NoticeTimeout = TimeSpan.FromSeconds(10),
            }.IsValid()
        );
    }

    private static ImmutableHashSet<string> Groups(params string[] groups) =>
        ImmutableHashSet.Create(StringComparer.Ordinal, groups);

    private static ImmutableHashSet<string> Groups(IEnumerable<int> numbers) =>
        ImmutableHashSet.CreateRange(
            StringComparer.Ordinal,
            numbers.Select(n => "g" + n)
        );
}
