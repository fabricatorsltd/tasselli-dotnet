using System.Security.Cryptography;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// Pins the hash or the bytes of every canonical structure, computed from the
// 0.37 code: nulls, empty strings, text outside ASCII and outside the basic
// plane, and each optional tail. A change to any of them breaks every chain
// sealed with it.
public sealed class AuditCanonicalVectorTests
{
    // One, two, three and four UTF-8 bytes per character.
    private const string Wide = "a\u00e8\u20ac\ud83d\ude80";

    private static readonly Guid Id = Guid.Parse(
        "0192f1d2-3c4b-7a00-8000-000000000001"
    );
    private static readonly Guid Other = Guid.Parse(
        "0192f1d2-3c4b-7a00-8000-000000000002"
    );
    private static readonly string Hash = string.Concat(
        Enumerable.Repeat("0123456789abcdef", 4)
    );

    [Fact]
    public void ChainHashesKeepTheirValues()
    {
        Assert.Equal(
            "50db1eb524621ce4d937fbe4de3065db6974942a3b52321b7d95421732b0f049",
            AuditHashes.Genesis("Records:default")
        );
        Assert.Equal(
            "9b879bcaf197cb8eff5c759dd90f410ff55bb82c9c2c86b1406b02d608a2dad1",
            AuditHashes.Genesis(Wide)
        );
        Assert.Equal(
            "13923f4e8396e428c229bc560611f26b2e1461591cb4ce779605a0216f2351fc",
            AuditHashes.Link(
                "Records:default",
                1,
                AuditHashes.Genesis("Records:default"),
                Hash,
                AuditSealStatus.Sealed
            )
        );
        Assert.Equal(
            "ad8dad452eec6c293b7f67aa127194f928e0a7be87e1b1123269a903aa288cc0",
            AuditHashes.Link(
                Wide,
                long.MaxValue,
                Hash,
                Hash,
                AuditSealStatus.ContentMismatch
            )
        );
    }

    [Fact]
    public void SignedPayloadsKeepTheirBytes()
    {
        Assert.Equal(
            "6d50cf1572c6e0d0ee04e7575c6c796a7d1bb0bbe02a14c7be75152c2b5b8f9e",
            Sha(
                AuditHashes.CheckpointPayload(
                    "Records:default",
                    42,
                    Hash,
                    638_000_000_000_000_000,
                    "k1",
                    "ES256"
                )
            )
        );
        Assert.Equal(
            "8c3ade15b86aa613c724b44794103b794df832e0c98d11f7618cfd1c12c811b5",
            Sha(
                AuditHashes.RetirementPayload(
                    "Records:default",
                    42,
                    Hash,
                    Id,
                    638_000_000_000_000_000,
                    638_000_000_000_000_001,
                    Other,
                    40,
                    "k1",
                    "ES256"
                )
            )
        );
    }

    [Fact]
    public void EntriesKeepTheirHashes()
    {
        Assert.Equal(
            "ac62b5ebfe8c723fd8ade2cf423d673de74c4b21c1b694a4707492c518d1418a",
            Entry("{}").ComputeHash()
        );
        Assert.Equal(
            "1f027210f1a9aa91dab24b14bc3327198fd48a52ff04c3e2b030d9001ec1f59f",
            Entry("").ComputeHash()
        );
        Assert.Equal(
            "3338b62144300e5b7272623c8b6b1d0a3ce2483fd98463fda518ab372ad52891",
            (
                Entry(Wide) with
                {
                    OnBehalfOfKey = "staff-2",
                    SessionId = Other,
                    DisplayName = Wide,
                    ReasonCode = "",
                    ReasonText = Wide,
                    Authority = "cloud",
                    CorrelationId = "c-1",
                    TargetEntryId = Other,
                    PayloadVersion = AuditRecordContent.HintedPayloadVersion,
                }
            ).ComputeHash()
        );
        // Long enough for every buffer, with each width at every offset.
        Assert.Equal(
            "c0a0446e36ee0a5ffe57d7e7fcc67378ba10a18dd39272fae2174daea342b514",
            Entry(string.Concat(Enumerable.Repeat(Wide, 5_000))).ComputeHash()
        );
        Assert.Equal(
            "3c101557a95620ff150977c441694512345489b082e48215312c3c7db93fe256",
            Entry(new string('x', 262_144)).ComputeHash()
        );
    }

    [Fact]
    public void AccessEventsKeepTheirHashes()
    {
        AccessAuditContent bare = new(
            Id,
            "Access:default",
            638_000_000_000_000_000,
            Hash,
            null,
            "Authentication.LoginFailed",
            null,
            null,
            null
        );
        AccessInspectionDetails inspection = new(
            "Records:default",
            1,
            42,
            null,
            false,
            Hash,
            null
        );
        AccessActionDetails action = new(
            "project.delete",
            null,
            null,
            Hash,
            Hash,
            null,
            null
        );
        AccessPolicyDetails access = new(
            "evaluated",
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            null
        );
        Assert.Equal(
            "e4f8f4ab6fcc558a52d165e01730e6de3906eb791e5c3f13508253d9f198d5df",
            bare.ComputeHash()
        );
        Assert.Equal(
            "b685decebba54e4c68a9ecde9152043ea12d7d4712b52496f380dab2dd5c955d",
            (
                bare with
                {
                    AccountKey = Hash,
                    ActorKey = Wide,
                    SessionId = Other,
                    Commitment = Hash,
                    Inspection = inspection,
                    Action = action,
                    Access = access,
                }
            ).ComputeHash()
        );
        Assert.Equal(
            "e3209ddaff6f41601f75a62c921efda3240bf302278b97d690b2926160fe8dda",
            (bare with { Access = access }).ComputeHash()
        );

        Assert.Equal(
            "62f9693b7a4e1e11bb865e2c6e6aeba5d7a1a7484f365ea965d56c08063da936",
            inspection.Digest()
        );
        Assert.Equal(
            "a71a41c521d53217b234a54af0ac8574631af9e2a67878b6612c898398398635",
            (
                inspection with
                {
                    Format = Wide,
                    IncludesProtectedValues = true,
                    OnBehalfOfKey = "",
                    Database = 3,
                }
            ).Digest()
        );
        Assert.Equal(
            "a48687c54c314e69c77f78d87f8256285a9e5cee8ad075b09b54db49d3189b29",
            action.Digest()
        );
        Assert.Equal(
            "5121ac813cdb47599ab435333bf2d17516e7f2983eb506de0c57efe2356968e0",
            (
                action with
                {
                    ResourceKind = Wide,
                    TargetDigests = Hash,
                    OperationDigest = Hash,
                    Method = "totp",
                }
            ).Digest()
        );
        Assert.Equal(
            "3367859cd55f6fcb894eac4196f5137a77367696b896eb0cd5988815c1b60f72",
            access.Digest(Id)
        );
        Assert.Equal(
            "97e6ea4c1c586158fd26d72dd513fd9b2fd7115600187238d81194e2de9391f1",
            new AccessPolicyDetails(
                "rule-changed",
                "login",
                "deny",
                "country",
                "r1",
                "z1",
                "t1",
                "b1",
                "IT",
                1,
                2,
                3,
                4,
                "{\"name\":\"" + Wide + "\"}"
            ).Digest(Id)
        );
    }

    [Fact]
    public void AnEntryQueryKeepsItsHashAndBinding()
    {
        var query = new AuditEntryQuery("default")
        {
            EntityType = "batch",
            EntityKey = Wide,
            FromUtc = new DateTimeOffset(2026, 12, 21, 0, 0, 0, TimeSpan.Zero),
            Cursor = "next",
        };
        Assert.Equal(
            "876ae54f46cf84210eb145ad42539497fd96bd6932d727068d7db2c151390cc0",
            query.Hash()
        );
        Assert.Equal(
            "8bb6018b490b86de76e7bcd660ba43e8",
            Convert.ToHexStringLower(query.Binding())
        );
    }

    private static string Sha(byte[] payload) =>
        Convert.ToHexStringLower(SHA256.HashData(payload));

    private static AuditRecordContent Entry(string payload) =>
        new(
            Id,
            "Records:default",
            638_000_000_000_000_000,
            1,
            2,
            "batch",
            "key",
            "staff-1",
            1,
            null,
            null,
            null,
            null,
            null,
            null,
            null,
            Other,
            null,
            AuditRecordContent.CurrentPayloadVersion,
            payload
        );
}
