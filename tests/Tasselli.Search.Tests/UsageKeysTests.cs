using Tasselli.Application.Scoping;
using Tasselli.Application.Usage;

namespace Tasselli.Search.Tests;

public sealed class UsageKeysTests
{
    [Fact]
    public void ScopeKeysAreLengthPrefixedSoSegmentsCannotCollide()
    {
        string first = UsageKeys.ScopeKey(new("ab", "c", "d"));
        string second = UsageKeys.ScopeKey(new("a", "bc", "d"));
        string third = UsageKeys.ScopeKey(new("a", "b", "cd"));
        Assert.Equal(3, new[] { first, second, third }.Distinct().Count());
        Assert.Equal(64, first.Length);
        Assert.Matches("^[0-9a-f]{64}$", first);
        Assert.NotEqual(
            UsageKeys.TenantKey("t-42"),
            UsageKeys.ScopeKey(new("t-42", "c", "a"))
        );
        Assert.Throws<ArgumentException>(() =>
            UsageKeys.ScopeKey(new("", "c", "a"))
        );
        Assert.Throws<ArgumentException>(() =>
            UsageKeys.ScopeKey(new("t\u0007", "c", "a"))
        );
    }

    [Fact]
    public void AResultBecomesARecordKeyOfAtMost193Characters()
    {
        UsageKey key = UsageKeys.ForResult("order", "8812");
        Assert.Equal(UsageKind.Record, key.Kind);
        Assert.Equal("order:8812", key.Id);
        Assert.True(UsageKeys.IsKey(key));
        string longest = UsageKeys
            .ForResult(new string('t', 64), new string('9', 128))
            .Id;
        Assert.Equal(193, longest.Length);
        Assert.Throws<ArgumentException>(() =>
            UsageKeys.ForResult("Order", "1")
        );
    }

    [Theory]
    [InlineData(UsageKind.Page, "orders.list", true)]
    [InlineData(UsageKind.Action, "invoice.create", true)]
    [InlineData(UsageKind.Record, "order:8812", true)]
    [InlineData(UsageKind.Record, "has space", false)]
    [InlineData(UsageKind.Page, "", false)]
    [InlineData((UsageKind)9, "x", false)]
    public void AUsageKeyHasADefinedKindAndAnOpaqueId(
        UsageKind kind,
        string id,
        bool valid
    ) => Assert.Equal(valid, UsageKeys.IsKey(new(kind, id)));

    [Fact]
    public void TheWorkScopeSegmentsFollowTheCacheScopeRules()
    {
        Assert.True(WorkScopes.IsValid(new("t", "c", "a")));
        Assert.False(WorkScopes.IsValid(null));
        Assert.False(WorkScopes.IsValid(new(" ", "c", "a")));
        Assert.False(WorkScopes.IsValid(new("t", new string('c', 201), "a")));
        Assert.False(WorkScopes.IsValid(new("t", "c", "a\nb")));
    }

    [Fact]
    public void TheUsageRecordsAreRedacted()
    {
        const string canary = "canary-item-id";

        Assert.DoesNotContain(
            canary,
            new UsageItem(new(UsageKind.Record, canary), canary, "/")
            {
                Subtitle = canary,
            }.ToString(),
            StringComparison.Ordinal
        );
        Assert.DoesNotContain(
            canary,
            new UsageRow(UsageKind.Record, canary, 1, 1, 1, 1, 1).ToString(),
            StringComparison.Ordinal
        );
        Assert.Equal(
            "[usage list]",
            new UsageList([], false, false).ToString()
        );
    }
}
