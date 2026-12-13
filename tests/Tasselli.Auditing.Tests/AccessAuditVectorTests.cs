using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// Pins every access encoding sealed before 0.34.0, computed from the 0.33
// code: an event without a detail, with an inspection (with and without its
// database), with an action, and with both. A change to any of them breaks
// every chain sealed with it.
public sealed class AccessAuditVectorTests
{
    private const string BareHash =
        "85d6034cfdba80fad4a761e004800fcf0caeb2ad4826dacf3900cac9d81084c5";

    private const string BareJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":null,"eventCode":"Authentication.LoginFailed","actorKey":null,"sessionId":null,"commitment":null,"inspection":null,"contentHash":"85d6034cfdba80fad4a761e004800fcf0caeb2ad4826dacf3900cac9d81084c5"}""";

    private const string InspectionHash =
        "d55d98d801a6adfcb8a633fccb61477448b85141a7534762d23d1b8322c60df8";

    private const string InspectionJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Authentication.SessionCreated","actorKey":null,"sessionId":"0192f1d2-3c4b-7a00-8000-000000000002","commitment":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","inspection":{"chainId":"Access:default","fromSequence":1,"toSequence":42,"format":"JsonLines","includesProtectedValues":true,"performedByKey":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","onBehalfOfKey":null},"contentHash":"d55d98d801a6adfcb8a633fccb61477448b85141a7534762d23d1b8322c60df8"}""";

    private const string InspectionDatabaseHash =
        "62a27b197730291e9c1fa16ed942b86d3fdeedf32d7a22df9e001a0bcf4e90da";

    private const string InspectionDatabaseJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Authentication.SessionCreated","actorKey":null,"sessionId":"0192f1d2-3c4b-7a00-8000-000000000002","commitment":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","inspection":{"chainId":"Access:default","fromSequence":1,"toSequence":42,"format":"JsonLines","includesProtectedValues":true,"performedByKey":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","onBehalfOfKey":null,"database":3},"contentHash":"62a27b197730291e9c1fa16ed942b86d3fdeedf32d7a22df9e001a0bcf4e90da"}""";

    private const string ActionHash =
        "8e9ba3f51dba061b1b1570252a905f013752ae575ce876697c809d9851f5a8dc";

    private const string ActionJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Authentication.SessionCreated","actorKey":null,"sessionId":"0192f1d2-3c4b-7a00-8000-000000000002","commitment":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","inspection":null,"action":{"action":"project.delete","resourceKind":"project","targetDigests":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","requestDigest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","stateDigest":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","operationDigest":null,"method":"totp"},"contentHash":"8e9ba3f51dba061b1b1570252a905f013752ae575ce876697c809d9851f5a8dc"}""";

    private const string InspectionActionHash =
        "1b3f6f5242c069f9bb146e28be2f8444ec955c3d586b36e167eb52164683fa09";

    private const string InspectionActionJson =
        """{"id":"0192f1d2-3c4b-7a00-8000-000000000001","chainId":"Access:default","occurredUtcTicks":638000000000000000,"authorityHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","accountKey":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","eventCode":"Authentication.SessionCreated","actorKey":null,"sessionId":"0192f1d2-3c4b-7a00-8000-000000000002","commitment":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","inspection":{"chainId":"Access:default","fromSequence":1,"toSequence":42,"format":"JsonLines","includesProtectedValues":true,"performedByKey":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","onBehalfOfKey":null},"action":{"action":"project.delete","resourceKind":"project","targetDigests":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","requestDigest":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","stateDigest":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","operationDigest":null,"method":"totp"},"contentHash":"1b3f6f5242c069f9bb146e28be2f8444ec955c3d586b36e167eb52164683fa09"}""";

    [Fact]
    public void AnEventWithoutAnyDetailKeepsItsHashAndExport() =>
        AssertVector(Bare(), BareHash, BareJson);

    [Fact]
    public void AnInspectionEventKeepsItsHashAndExport() =>
        AssertVector(
            Plain() with
            {
                Inspection = Inspection(),
            },
            InspectionHash,
            InspectionJson
        );

    [Fact]
    public void AnInspectionOfALegacyDatabaseKeepsItsHashAndExport() =>
        AssertVector(
            Plain() with
            {
                Inspection = Inspection() with { Database = 3 },
            },
            InspectionDatabaseHash,
            InspectionDatabaseJson
        );

    [Fact]
    public void AnActionEventKeepsItsHashAndExport() =>
        AssertVector(
            Plain() with
            {
                Action = Action(),
            },
            ActionHash,
            ActionJson
        );

    [Fact]
    public void AnEventWithAnInspectionAndAnActionKeepsItsHashAndExport() =>
        AssertVector(
            Plain() with
            {
                Inspection = Inspection(),
                Action = Action(),
            },
            InspectionActionHash,
            InspectionActionJson
        );

    private static void AssertVector(
        AccessAuditContent content,
        string hash,
        string json
    )
    {
        Assert.Equal(hash, content.ComputeHash());
        Assert.Equal(json, content.ToJson(hash).GetRawText());
        Assert.Equal(
            hash,
            new AccessAuditContentHasher().Compute(content.ToJson(hash))
        );
        Assert.DoesNotContain("\"access\"", json, StringComparison.Ordinal);
    }

    private static AccessAuditContent Plain() =>
        new(
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000001"),
            "Access:default",
            638_000_000_000_000_000,
            new string('a', 64),
            new string('b', 64),
            "Authentication.SessionCreated",
            null,
            Guid.Parse("0192f1d2-3c4b-7a00-8000-000000000002"),
            new string('c', 64)
        );

    private static AccessAuditContent Bare() =>
        Plain() with
        {
            AccountKey = null,
            SessionId = null,
            Commitment = null,
            EventCode = "Authentication.LoginFailed",
        };

    private static AccessInspectionDetails Inspection() =>
        new(
            "Access:default",
            1,
            42,
            "JsonLines",
            true,
            new string('d', 64),
            null
        );

    private static AccessActionDetails Action() =>
        new(
            "project.delete",
            "project",
            new string('d', 64),
            new string('e', 64),
            new string('f', 64),
            null,
            "totp"
        );
}
