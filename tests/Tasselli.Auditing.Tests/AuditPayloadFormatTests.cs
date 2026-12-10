using System.Text;
using System.Text.Json;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// Format 1 is hashed text: these constants were captured from 0.31.0 and
// must never change.
public sealed class AuditPayloadFormatTests
{
    private const string GoldenPayload = """
        [{"name":"Active","old":false,"new":true},{"name":"City","old":"Citt\u00E0 \uD83D\uDE00","new":null},{"name":"Name","old":"B-1","new":"B-2"},{"name":"Note","capture":"protected","old":"enc:Im9sZCBub3RlIg==","new":"enc:Im5ldyBub3RlIg=="},{"name":"Price","old":1.50,"new":2},{"name":"Quantity","new":3},{"name":"Secret","capture":"excluded"},{"name":"Version","storeGenerated":true}]
        """;
    private const string GoldenHash =
        "33c1d6fa7b4641f7a4481a7a9ed578c51737a631f0b528bf72d9d91d9210b3df";

    [Fact]
    public void Format1PayloadAndHashAreByteForByteUnchanged()
    {
        string payload = AuditPayload.Write(
            GoldenFields(),
            new ReversibleProtector(),
            "default",
            "batch"
        );
        Assert.Equal(GoldenPayload, payload);
        Assert.Equal(GoldenHash, GoldenEntry(payload).ContentHash);
    }

    [Fact]
    public void APayloadPastTheColumnLimitIsRefused()
    {
        // [{"name":"Name","new":""}] is 26 characters around the value.
        static string Payload(int length) =>
            AuditPayload.Write(
                [
                    new(
                        "Name",
                        AuditFieldCapture.Plain,
                        null,
                        Json("\"" + new string('a', length) + "\"")
                    ),
                ],
                null,
                "default",
                "batch"
            );
        Assert.Equal(
            AuditPayload.MaximumLength,
            Payload(AuditPayload.MaximumLength - 26).Length
        );
        Assert.Equal(
            AuditErrorCodes.PayloadTooLarge,
            Assert
                .Throws<AuditException>(() =>
                    Payload(AuditPayload.MaximumLength - 25)
                )
                .Code
        );
    }

    [Fact]
    public void HintsAtTheirLengthLimitsAreWrittenAndAnEmptyReferenceIsRefused()
    {
        static string Write(AuditPayloadField field) =>
            AuditPayload.Write([field], null, "default", "batch");
        var plain = new AuditPayloadField(
            "Status",
            AuditFieldCapture.Plain,
            null,
            Json("\"open\"")
        );
        string label = new('l', AuditPayload.MaximumLabelLength);
        Assert.Contains(
            "\"newLabel\":\"" + label + "\"",
            Write(
                plain with
                {
                    Format = AuditValueFormat.Enum,
                    NewLabel = label,
                }
            ),
            StringComparison.Ordinal
        );
        string referenceType = new('r', 256);
        Assert.Contains(
            referenceType,
            Write(
                plain with
                {
                    Format = AuditValueFormat.Reference,
                    ReferenceType = referenceType,
                }
            ),
            StringComparison.Ordinal
        );
        Assert.Equal(
            AuditErrorCodes.InvalidValue,
            Assert
                .Throws<AuditException>(() =>
                    Write(
                        plain with
                        {
                            Format = AuditValueFormat.Reference,
                            ReferenceType = "",
                        }
                    )
                )
                .Code
        );
    }

    internal static AuditPayloadField[] GoldenFields() =>
        [
            new(
                "Name",
                AuditFieldCapture.Plain,
                Json("\"B-1\""),
                Json("\"B-2\"")
            ),
            new("Quantity", AuditFieldCapture.Plain, null, Json("3")),
            new(
                "City",
                AuditFieldCapture.Plain,
                Json("\"Citt\u00e0 \ud83d\ude00\""),
                Json("null")
            ),
            new("Secret", AuditFieldCapture.Excluded, null, null),
            new("Version", AuditFieldCapture.Plain, null, null)
            {
                StoreGenerated = true,
            },
            new(
                "Note",
                AuditFieldCapture.Protected,
                Json("\"old note\""),
                Json("\"new note\"")
            ),
            new("Price", AuditFieldCapture.Plain, Json("1.50"), Json("2")),
            new("Active", AuditFieldCapture.Plain, Json("false"), Json("true")),
        ];

    internal static AuditEntryRecord GoldenEntry(
        string payload,
        int version = 1
    )
    {
        var entry = new AuditEntryRecord
        {
            Id = new Guid("0197a000-0000-7000-8000-000000000001"),
            ChainId = "Records:default",
            RecordedUtcTicks = 639_000_000_000_000_000,
            Stream = AuditStream.Records,
            Action = AuditAction.Modified,
            EntityType = "batch",
            EntityKey = "[\"k-1\"]",
            PerformedByKey = "staff-1",
            ActorKind = AuditActorKind.User,
            DisplayName = "Ada Staff",
            ReasonCode = "fix",
            TransactionId = new Guid("0197a000-0000-7000-8000-000000000002"),
            PayloadVersion = version,
            Payload = payload,
        };
        entry.ContentHash = entry.ToContent().ComputeHash();
        return entry;
    }

    private static JsonElement Json(string raw) =>
        JsonSerializer.SerializeToElement(JsonDocument.Parse(raw).RootElement);

    private sealed class ReversibleProtector : ISecretProtector
    {
        public string Protect(SecretProtectionScope scope, string plaintext) =>
            "enc:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(plaintext));

        public string Unprotect(
            SecretProtectionScope scope,
            string ciphertext
        ) => Encoding.UTF8.GetString(Convert.FromBase64String(ciphertext[4..]));
    }
}
