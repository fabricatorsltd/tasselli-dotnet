using System.Collections.Immutable;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.Access;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.EntityFrameworkCore;

// The stored and audited text of zones, rules, blocks and country lists. The
// text is canonical (RFC 8785) JSON built from strings, booleans, null,
// objects and arrays only, so it can be hashed into an audit row, which has
// no numbers: instants and ages are strings.
internal static class AccessPolicyJson
{
    private static readonly string[] PointNames =
    [
        nameof(AccessPoint.Login),
        nameof(AccessPoint.Refresh),
        nameof(AccessPoint.TenantEntry),
        nameof(AccessPoint.StepUp),
        nameof(AccessPoint.Anonymous),
    ];

    private static readonly string[] MethodNames =
    [
        nameof(LoginMethods.Password),
        nameof(LoginMethods.Passkey),
        nameof(LoginMethods.ExternalProvider),
        nameof(LoginMethods.EmailLink),
    ];

    internal static string Networks(ImmutableArray<string> networks) =>
        CanonicalJson.Write(Strings(networks));

    internal static ImmutableArray<string> ReadNetworks(string json) =>
        ReadStrings(JsonDocument.Parse(json).RootElement);

    internal static IReadOnlyDictionary<string, object?> ZoneDocument(
        TenantNetworkZone zone
    ) =>
        new Dictionary<string, object?>
        {
            ["deny"] = zone.Deny,
            ["displayName"] = zone.Zone.DisplayName,
            ["id"] = zone.Zone.Id,
            ["networks"] = Strings(zone.Zone.Networks),
        };

    internal static IReadOnlyDictionary<string, object?> BlockDocument(
        SourceBlock block
    ) =>
        new Dictionary<string, object?>
        {
            ["expiresAt"] = block.ExpiresAt is { } at ? Instant(at) : null,
            ["id"] = block.Id,
            ["networks"] = Strings(block.Networks),
            ["permanent"] = block.Permanent,
            ["reason"] = block.Reason,
        };

    internal static IReadOnlyDictionary<string, object?> CountriesDocument(
        CountryConditions countries
    ) =>
        new Dictionary<string, object?>
        {
            ["allowOnlyCountries"] = Strings(countries.AllowOnlyCountries),
            ["denyCountries"] = Strings(countries.DenyCountries),
        };

    internal static string Countries(CountryConditions countries) =>
        CanonicalJson.Write(CountriesDocument(countries));

    internal static CountryConditions ReadCountries(string json)
    {
        using var document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        return new(
            ReadStrings(root.GetProperty("denyCountries")),
            ReadStrings(root.GetProperty("allowOnlyCountries"))
        );
    }

    internal static IReadOnlyDictionary<string, object?> SettingsDocument(
        AccessTenantSettings settings
    ) =>
        new Dictionary<string, object?>
        {
            ["acceptRelaxations"] = settings.AcceptRelaxations,
        };

    internal static string Settings(AccessTenantSettings settings) =>
        CanonicalJson.Write(SettingsDocument(settings));

    internal static AccessTenantSettings ReadSettings(string json)
    {
        using var document = JsonDocument.Parse(json);
        return new(
            document.RootElement.GetProperty("acceptRelaxations").GetBoolean()
        );
    }

    internal static IReadOnlyDictionary<string, object?> RuleDocument(
        AccessRule rule
    ) =>
        new Dictionary<string, object?>
        {
            ["id"] = rule.Id,
            ["methods"] = Flags((int)rule.Methods, MethodNames, name =>
                (int)Enum.Parse<LoginMethods>(name)
            ),
            ["outcome"] = rule.Outcome.ToString(),
            ["points"] = Flags((int)rule.Points, PointNames, name =>
                (int)Enum.Parse<AccessPoint>(name)
            ),
            ["stepUpMaximumAgeTicks"] = rule.StepUpMaximumAge is { } age
                ? age.Ticks.ToString(CultureInfo.InvariantCulture)
                : null,
            ["subjectRoles"] = Strings(rule.SubjectRoles),
            ["tenantRoles"] = Strings(rule.TenantRoles),
            ["zone"] = rule.Zone.ToString(),
            ["zoneId"] = rule.ZoneId,
        };

    internal static string Rule(AccessRule rule) =>
        CanonicalJson.Write(RuleDocument(rule));

    internal static AccessRule ReadRule(string json)
    {
        using var document = JsonDocument.Parse(json);
        JsonElement root = document.RootElement;
        int points = 0;
        foreach (string name in ReadStrings(root.GetProperty("points")))
        {
            points |= (int)Enum.Parse<AccessPoint>(name);
        }
        int methods = 0;
        foreach (string name in ReadStrings(root.GetProperty("methods")))
        {
            methods |= (int)Enum.Parse<LoginMethods>(name);
        }
        string? age = root.GetProperty("stepUpMaximumAgeTicks").GetString();
        return new AccessRule(
            root.GetProperty("id").GetString()!,
            (AccessPoint)points,
            Enum.Parse<AccessOutcome>(root.GetProperty("outcome").GetString()!)
        )
        {
            Zone = Enum.Parse<ZoneCondition>(
                root.GetProperty("zone").GetString()!
            ),
            ZoneId = root.GetProperty("zoneId").GetString(),
            SubjectRoles = ReadStrings(root.GetProperty("subjectRoles")),
            TenantRoles = ReadStrings(root.GetProperty("tenantRoles")),
            Methods = (LoginMethods)methods,
            StepUpMaximumAge = age is null
                ? null
                : TimeSpan.FromTicks(
                    long.Parse(age, CultureInfo.InvariantCulture)
                ),
        };
    }

    // The source hash row: the snapshot hash and the networks of its allow
    // zones in compact form, which the next snapshot is compared with.
    internal static string SourceHash(
        string hash,
        ImmutableArray<string> allowNetworks
    ) =>
        CanonicalJson.Write(
            new Dictionary<string, object?>
            {
                ["allow"] = Strings(allowNetworks),
                ["hash"] = hash,
            }
        );

    internal static string ReadSourceHash(string json)
    {
        using var document = JsonDocument.Parse(json);
        return document.RootElement.GetProperty("hash").GetString()!;
    }

    // The allow networks of the previous snapshot, or null for a row written
    // without them.
    internal static ImmutableArray<string>? ReadSourceNetworks(string json)
    {
        using var document = JsonDocument.Parse(json);
        return
            document.RootElement.TryGetProperty("allow", out JsonElement allow)
            && allow.ValueKind == JsonValueKind.Array
            ? ReadStrings(allow)
            : null;
    }

    // The hash of a zone source snapshot: SHA-256 of the canonical JSON array
    // of its zones ordered by id, with each zone's networks ordered
    // ordinally, as lowercase hex. A reordering by the source does not
    // change it.
    internal static string SnapshotHash(ImmutableArray<TenantNetworkZone> zones)
    {
        List<object?> ordered =
        [
            .. zones
                .OrderBy(zone => zone.Zone.Id, StringComparer.Ordinal)
                .Select(zone =>
                    (object?)
                        new Dictionary<string, object?>
                        {
                            ["deny"] = zone.Deny,
                            ["displayName"] = zone.Zone.DisplayName,
                            ["id"] = zone.Zone.Id,
                            ["networks"] = Strings([
                                .. zone.Zone.Networks.Order(
                                    StringComparer.Ordinal
                                ),
                            ]),
                        }
                ),
        ];
        return Convert.ToHexStringLower(
            SHA256.HashData(CanonicalJson.ToUtf8(ordered))
        );
    }

    internal static List<object?> ZoneDocuments(
        ImmutableArray<TenantNetworkZone> zones
    ) =>
        [
            .. zones
                .OrderBy(zone => zone.Zone.Id, StringComparer.Ordinal)
                .Select(zone => (object?)ZoneDocument(zone)),
        ];

    internal static List<object?> Strings(ImmutableArray<string> values) =>
        values.IsDefault ? [] : [.. values.Select(value => (object?)value)];

    internal static string Instant(DateTimeOffset at) =>
        at.UtcDateTime.ToString(
            "yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'",
            CultureInfo.InvariantCulture
        );

    private static List<object?> Flags(
        int value,
        string[] names,
        Func<string, int> bit
    ) =>
        [
            .. names
                .Where(name => (value & bit(name)) != 0)
                .Select(n => (object?)n),
        ];

    private static ImmutableArray<string> ReadStrings(JsonElement array) =>
        [.. array.EnumerateArray().Select(item => item.GetString()!)];
}
