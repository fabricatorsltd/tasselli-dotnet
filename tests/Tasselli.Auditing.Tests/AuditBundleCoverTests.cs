using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// Whatever the chain and its signatures do not cover in an export is reported.
public sealed partial class AuditChainTests
{
    [Fact]
    public async Task AnUnalteredExportWithRevealedValuesIsValid()
    {
        (string[] lines, IReadOnlyList<AuditPublicKey> keys) =
            await RevealedAsync();
        Assert.Contains(
            "\"revealed\":{\"Note\"",
            lines[0],
            StringComparison.Ordinal
        );
        AuditVerificationReport report = await VerifyTextAsync(
            string.Join('\n', lines),
            keys
        );
        Assert.True(report.IsValid, string.Join(",", report.Issues));
    }

    [Theory]
    [InlineData("entry member")]
    [InlineData("content member")]
    [InlineData("content member twice")]
    [InlineData("seal member")]
    [InlineData("checkpoint member")]
    [InlineData("revealed field")]
    [InlineData("revealed field text")]
    [InlineData("revealed empty field")]
    [InlineData("revealed side")]
    [InlineData("revealed side twice")]
    [InlineData("revealed text")]
    [InlineData("entry without a seal")]
    [InlineData("entry before another")]
    [InlineData("entry after the last seal")]
    [InlineData("unknown line")]
    [InlineData("second manifest")]
    [InlineData("checkpoint of another chain")]
    [InlineData("checkpoint after the range")]
    public async Task WhatNothingCoversInAnExportIsReported(string change)
    {
        (string[] lines, IReadOnlyList<AuditPublicKey> keys) =
            await RevealedAsync();
        // entry, seal, entry, seal, checkpoint, manifest
        Assert.Equal(6, lines.Length);
        string forged = Edit(lines[0], line =>
        {
            line["content"]!["id"] = Guid.NewGuid().ToString("D");
            line["content"]!["entityKey"] = "[\"forged\"]";
        });
        string[] altered = change switch
        {
            "entry member" => With(0, line => line["note"] = "x"),
            "content member" => With(0, line => line["content"]!["note"] = "x"),
            "content member twice" =>
            [
                lines[0]
                    .Replace(
                        "\"content\":{",
                        "\"content\":{\"displayName\":\"x\",",
                        StringComparison.Ordinal
                    ),
                .. lines[1..],
            ],
            "seal member" => With(1, line => line["note"] = "x"),
            "checkpoint member" => With(4, line => line["note"] = "x"),
            "revealed field" => With(0, line =>
                line["revealed"]!["Name"] = Value("x")
            ),
            "revealed field text" => With(0, line =>
                line["revealed"]!["Note"] = "x"
            ),
            "revealed empty field" => With(0, line =>
                line["revealed"]!["x"] = new JsonObject()
            ),
            "revealed side" => With(0, line =>
                line["revealed"]!["Note"]!["old"] = "x"
            ),
            "revealed side twice" =>
            [
                lines[0]
                    .Replace(
                        "\"revealed\":{\"Note\":{",
                        "\"revealed\":{\"Note\":{\"new\":\"x\",",
                        StringComparison.Ordinal
                    ),
                .. lines[1..],
            ],
            "revealed text" => With(0, line => line["revealed"] = "x"),
            "entry without a seal" => [.. lines[..2], forged, .. lines[4..]],
            "entry before another" => [forged, .. lines],
            "entry after the last seal" =>
            [
                .. lines[..4],
                forged,
                .. lines[4..],
            ],
            "unknown line" => ["{\"type\":\"note\",\"text\":\"x\"}", .. lines],
            "second manifest" => [lines[5], .. lines],
            "checkpoint of another chain" => Added(line =>
                line["chainId"] = "Records:other"
            ),
            _ => Added(line => line["sequence"] = 9),
        };
        Assert.NotEqual(lines, altered);

        AuditVerificationReport report = await VerifyTextAsync(
            string.Join('\n', altered),
            keys
        );

        Assert.False(report.IsValid);
        Assert.Contains(report.Issues, issue =>
            issue.Kind == AuditVerificationIssueKind.ContentAltered
        );

        string[] With(int index, Action<JsonObject> edit) =>
            [
                .. lines[..index],
                Edit(lines[index], edit),
                .. lines[(index + 1)..],
            ];

        string[] Added(Action<JsonObject> edit) =>
            [.. lines[..4], Edit(lines[4], edit), .. lines[4..]];
    }

    // The guide lists both as not proven by the chain.
    [Fact]
    public async Task AMissingRevealedMemberOrContentHashIsNotNoticed()
    {
        (string[] lines, IReadOnlyList<AuditPublicKey> keys) =
            await RevealedAsync();

        Assert.True(await ValidAsync(line => line.Remove("revealed")));
        Assert.True(
            await ValidAsync(line =>
                line["content"]!.AsObject().Remove("contentHash")
            )
        );
        Assert.False(
            await ValidAsync(line => line["content"]!["contentHash"] = "x")
        );

        async Task<bool> ValidAsync(Action<JsonObject> edit) =>
            (
                await VerifyTextAsync(
                    string.Join('\n', [Edit(lines[0], edit), .. lines[1..]]),
                    keys
                )
            ).IsValid;
    }

    [Fact]
    public async Task TheValuesAnExportRevealsAreCounted()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = f.CreateDbContext();
            var batch = new AuditBatch { Name = "a", Note = "before" };
            db.Add(batch);
            await db.SaveChangesAsync();
            batch.Note = "after";
            await db.SaveChangesAsync();
        }
        Assert.Equal(2, await f.SealAsync());
        await f.SignHeadAsync();
        string[] lines = await ExportedAsync(f, from: 2);
        Assert.Contains(
            "\"revealed\":{\"Note\":{\"old\":\"before\",\"new\":\"after\"}}",
            lines[0],
            StringComparison.Ordinal
        );

        // The old and the new value of one field are two. Without its key a
        // changed one is neither noticed nor an issue.
        foreach (
            string entry in new[]
            {
                lines[0],
                Edit(lines[0], line => line["revealed"]!["Note"]!["new"] = "x"),
            }
        )
        {
            AuditVerificationReport report = await VerifyTextAsync(
                string.Join('\n', [entry, .. lines[1..]]),
                f.Signer.PublicKeys
            );
            Assert.Equal(2, report.RevealedValues);
            Assert.Empty(report.Issues);
        }
        // The first entry has a new value only.
        Assert.Equal(3, await CountAsync(await ExportedAsync(f)));
        Assert.Equal(
            0,
            await CountAsync(await ExportedAsync(f, reveal: false))
        );
        Assert.Equal(0, (await f.VerifyAsync()).RevealedValues);

        async Task<long> CountAsync(string[] bundle) =>
            (
                await VerifyTextAsync(
                    string.Join('\n', bundle),
                    f.Signer.PublicKeys
                )
            ).RevealedValues;
    }

    // The comparison in the guide, for a system that holds the key.
    [Fact]
    public async Task WhoHoldsTheKeyComparesTheRevealedValues()
    {
        (string[] lines, _) = await RevealedAsync();
        string changed = Edit(lines[0], line =>
            line["revealed"]!["Note"]!["new"] = "x"
        );
        string removed = Edit(lines[0], line => line.Remove("revealed"));
        string id = JsonNode.Parse(lines[0])!["content"]![
            "id"
        ]!.GetValue<string>();

        Assert.Empty(await OthersAsync(lines));
        Assert.Equal([id], await OthersAsync([changed, .. lines[1..]]));
        Assert.Equal([id], await OthersAsync([removed, .. lines[1..]]));

        static async Task<List<string?>> OthersAsync(string[] lines)
        {
            using var bundle = new MemoryStream(
                Encoding.UTF8.GetBytes(string.Join('\n', lines))
            );
            var others = new List<string?>();
            await foreach (
                JsonElement line in AuditBundleFormat.ReadLinesAsync(
                    bundle,
                    default
                )
            )
            {
                if (line.GetProperty("type").GetString() != "entry")
                {
                    continue;
                }
                JsonElement content = line.GetProperty("content");
                JsonElement recorded = AuditPayload.Reveal(
                    content.GetProperty("payload").GetString()!,
                    AuditFixture.Protector,
                    "default",
                    content.GetProperty("entityType").GetString()!
                );
                if (
                    !line.TryGetProperty("revealed", out JsonElement revealed)
                    || !JsonElement.DeepEquals(revealed, recorded)
                )
                {
                    others.Add(content.GetProperty("id").GetString());
                }
            }
            return others;
        }
    }

    private static JsonObject Value(string text) => new() { ["new"] = text };

    private static string Edit(string line, Action<JsonObject> edit)
    {
        JsonObject root = JsonNode.Parse(line)!.AsObject();
        edit(root);
        string edited = root.ToJsonString();
        Assert.NotEqual(line, edited);
        return edited;
    }

    // An export of two entries with a protected value each, signed at its end.
    private static async Task<(
        string[] Lines,
        IReadOnlyList<AuditPublicKey> Keys
    )> RevealedAsync()
    {
        await using var f = new AuditFixture();
        await f.InitializeAsync();
        using (f.Scope.RunAs(AuditFixture.Staff))
        {
            foreach (string name in new[] { "a", "b" })
            {
                await using AuditTestContext db = f.CreateDbContext();
                db.Add(new AuditBatch { Name = name, Note = "note-" + name });
                await db.SaveChangesAsync();
            }
        }
        Assert.Equal(2, await f.SealAsync());
        Assert.NotNull(
            await f.SignHeadAsync()
                ?? await f.Source.LastCheckpointAsync(Chain, default)
        );
        return (await ExportedAsync(f), f.Signer.PublicKeys);
    }

    private static async Task<string[]> ExportedAsync(
        AuditFixture f,
        long? from = null,
        bool reveal = true
    )
    {
        using var output = new MemoryStream();
        await new AuditExporter(
            [f.Source],
            [],
            f.Clock,
            f.Signer,
            protector: AuditFixture.Protector
        ).ExportAsync(
            output,
            new AuditExportRequest(Chain, AuditExportFormat.JsonLines)
            {
                FromSequence = from,
                IncludeProtectedValues = reveal,
            },
            default
        );
        return Encoding
            .UTF8.GetString(output.ToArray())
            .Split('\n', StringSplitOptions.RemoveEmptyEntries);
    }
}
