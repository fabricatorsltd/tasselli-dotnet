using System.Collections.Immutable;
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore.Metadata;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.EntityFrameworkCore;
using static Tasselli.Integrations.Tests.AccessPolicyTestSupport;

namespace Tasselli.Integrations.Tests;

// The rows of the access policy store, their mapping and the canonical text
// the store keeps and audits.
public sealed class AccessPolicyRecordTests
{
    [Fact]
    public void ANewRowHoldsEmptyTextAndNoNetworks()
    {
        var zone = new NetworkZoneRecord();
        Assert.Equal("", zone.AuthorityHash);
        Assert.Equal("", zone.TenantId);
        Assert.Equal("", zone.Kind);
        Assert.Equal("", zone.ZoneId);
        Assert.Equal("", zone.DisplayName);
        Assert.Equal("[]", zone.Networks);
        Assert.Equal("", zone.Reason);
        Assert.Equal("[network zone record]", zone.ToString());

        var rule = new AccessRuleRecord();
        Assert.Equal("", rule.AuthorityHash);
        Assert.Equal("", rule.TenantId);
        Assert.Equal("", rule.RuleId);
        Assert.Equal("", rule.Kind);
        Assert.Equal("", rule.RuleJson);
        Assert.Equal("[access rule record]", rule.ToString());
    }

    [Fact]
    public async Task TheMappingBoundsEveryColumnAndGuardsTheVersion()
    {
        await using var f = new AccessStoreFixture(false);
        await using AccessStoreContext context = f.CreateDbContext();
        IEntityType zones = context.Model.FindEntityType(
            typeof(NetworkZoneRecord)
        )!;
        Assert.Equal(
            64,
            Length(zones, nameof(NetworkZoneRecord.AuthorityHash))
        );
        Assert.Equal(128, Length(zones, nameof(NetworkZoneRecord.TenantId)));
        Assert.Equal(16, Length(zones, nameof(NetworkZoneRecord.Kind)));
        Assert.Equal(8192, Length(zones, nameof(NetworkZoneRecord.Networks)));
        Assert.True(
            zones
                .FindProperty(nameof(NetworkZoneRecord.Version))!
                .IsConcurrencyToken
        );

        IEntityType rules = context.Model.FindEntityType(
            typeof(AccessRuleRecord)
        )!;
        Assert.Equal(64, Length(rules, nameof(AccessRuleRecord.AuthorityHash)));
        Assert.Equal(128, Length(rules, nameof(AccessRuleRecord.TenantId)));
        Assert.Equal(16, Length(rules, nameof(AccessRuleRecord.Kind)));
        Assert.Equal(16384, Length(rules, nameof(AccessRuleRecord.RuleJson)));
        Assert.True(
            rules
                .FindProperty(nameof(AccessRuleRecord.Version))!
                .IsConcurrencyToken
        );
    }

    // SHA-256 of the canonical array of the zones ordered by id, each with
    // its networks ordered ordinally.
    [Fact]
    public void TheSnapshotHashIsTheHashOfTheOrderedCanonicalZones()
    {
        ImmutableArray<TenantNetworkZone> zones =
        [
            TenantZone("b", "203.0.114.0/24"),
            new(
                new NetworkZone(
                    "a",
                    "a",
                    ["203.0.113.128/25", "203.0.113.0/25"]
                ),
                true
            ),
        ];
        const string expected =
            "[{\"deny\":true,\"displayName\":\"a\",\"id\":\"a\",\"networks\":[\"203.0.113.0/25\",\"203.0.113.128/25\"]},"
            + "{\"deny\":false,\"displayName\":\"b\",\"id\":\"b\",\"networks\":[\"203.0.114.0/24\"]}]";

        Assert.Equal(
            Convert.ToHexStringLower(
                SHA256.HashData(Encoding.UTF8.GetBytes(expected))
            ),
            AccessPolicyJson.SnapshotHash(zones)
        );
    }

    [Fact]
    public void TheAuditedZonesAreOrderedById()
    {
        List<object?> documents = AccessPolicyJson.ZoneDocuments([
            TenantZone("b", "203.0.114.0/24"),
            TenantZone("a", "203.0.113.0/24"),
        ]);

        Assert.Equal(
            ["a", "b"],
            documents.Select(document =>
                ((IReadOnlyDictionary<string, object?>)document!)["id"]
            )
        );
    }

    [Fact]
    public void ADefaultListIsWrittenEmpty() =>
        Assert.Empty(AccessPolicyJson.Strings(default));

    [Fact]
    public void TheLoginMethodsOfARuleSurviveTheStoredText()
    {
        AccessRule rule = Rule(
            "by-method",
            AccessOutcome.Deny,
            AccessPoint.Login,
            methods: LoginMethods.Password | LoginMethods.EmailLink
        );

        Assert.Equal(
            LoginMethods.Password | LoginMethods.EmailLink,
            AccessPolicyJson.ReadRule(AccessPolicyJson.Rule(rule)).Methods
        );
    }

    // Stored text is read as a union of its names, so a name written twice,
    // as a direct edit can leave it, still counts once.
    [Fact]
    public void ANameWrittenTwiceIsReadOnce()
    {
        string json = AccessPolicyJson
            .Rule(
                Rule(
                    "by-method",
                    AccessOutcome.Deny,
                    AccessPoint.Login,
                    methods: LoginMethods.Password
                )
            )
            .Replace(
                "\"methods\":[\"Password\"]",
                "\"methods\":[\"Password\",\"Password\"]",
                StringComparison.Ordinal
            )
            .Replace(
                "\"points\":[\"Login\"]",
                "\"points\":[\"Login\",\"Login\"]",
                StringComparison.Ordinal
            );

        Assert.Contains("\"Login\",\"Login\"", json, StringComparison.Ordinal);
        Assert.Contains(
            "\"Password\",\"Password\"",
            json,
            StringComparison.Ordinal
        );

        AccessRule rule = AccessPolicyJson.ReadRule(json);
        Assert.Equal(AccessPoint.Login, rule.Points);
        Assert.Equal(LoginMethods.Password, rule.Methods);
    }

    private static int? Length(IEntityType type, string property) =>
        type.FindProperty(property)!.GetMaxLength();
}
