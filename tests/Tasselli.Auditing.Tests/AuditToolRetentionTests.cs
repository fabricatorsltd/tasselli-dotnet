using System.Text.Json;
using Tasselli.Auditing;

namespace Tasselli.Integrations.Tests;

// The tool over a bundle of a retired chain: it needs the retention keys and
// the minimum retention of the chain's class, and without a receipt parser
// for the host's anchor format the retirement time stays unattested.
public sealed partial class AuditToolTests
{
    [Theory]
    [InlineData("verify", "a.jsonl", "--minimum-retention")]
    [InlineData("verify", "a.jsonl", "--minimum-retention", "default")]
    [InlineData("verify", "a.jsonl", "--minimum-retention", "default=0d")]
    [InlineData("verify", "a.jsonl", "--minimum-retention", "default=10y")]
    [InlineData("verify", "a.jsonl", "--minimum-retention", "R2=10d")]
    [InlineData(
        "verify",
        "a.jsonl",
        "--minimum-retention",
        "r2=10d",
        "--minimum-retention",
        "r2=11d"
    )]
    [InlineData("verify", "a.jsonl", "--retention-keys")]
    public async Task MinimumRetentionAndRetentionKeyUsageErrorsExitTwo(
        params string[] args
    )
    {
        ToolResult result = await RunToolAsync(args);

        Assert.Equal(2, result.ExitCode);
    }

    [Fact]
    public async Task ARetiredBundleIsRefusedWithoutTheClassValueOrTheRetentionKeys()
    {
        (string bundle, string keys, string retentionKeys) =
            await RetiredBundleAsync();

        ToolResult noRetentionKeys = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--minimum-retention",
            "default=365d"
        );
        ToolResult noClassValue = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--retention-keys",
            retentionKeys,
            "--minimum-retention",
            "r2=365d"
        );

        Assert.Equal(2, noRetentionKeys.ExitCode);
        Assert.Equal(2, noClassValue.ExitCode);
        Assert.Contains("retention class default", noClassValue.Error);
    }

    [Fact]
    public async Task ARetiredBundleWithoutAReceiptIsConsistentButUnattested()
    {
        (string bundle, string keys, string retentionKeys) =
            await RetiredBundleAsync();

        ToolResult result = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--retention-keys",
            retentionKeys,
            "--minimum-retention",
            "default=365d",
            "--json"
        );

        Assert.Equal(1, result.ExitCode);
        using var report = JsonDocument.Parse(result.Output);
        Assert.Equal(
            "unauthenticated",
            report.RootElement.GetProperty("status").GetString()
        );
        Assert.Equal(
            7,
            report.RootElement.GetProperty("retiredThrough").GetInt64()
        );
        Assert.Equal(
            [nameof(AuditVerificationIssueKind.RetirementUnattested)],
            report
                .RootElement.GetProperty("issues")
                .EnumerateArray()
                .Select(issue => issue.GetProperty("kind").GetString())
        );

        // A minimum retention longer than the checkpoint's age breaks it.
        ToolResult early = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--retention-keys",
            retentionKeys,
            "--minimum-retention",
            "default=400d"
        );
        Assert.Equal(1, early.ExitCode);
        Assert.Contains("RetirementInvalid", early.Output);
        Assert.Contains("BROKEN", early.Output);
    }

    [Fact]
    public async Task ARetiredRangeBundleReportsRangeRetired()
    {
        (string bundle, string keys, string retentionKeys) =
            await RetiredBundleAsync(toSequence: 3);

        ToolResult json = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--retention-keys",
            retentionKeys,
            "--minimum-retention",
            "default=365d",
            "--json"
        );
        ToolResult text = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--retention-keys",
            retentionKeys,
            "--minimum-retention",
            "default=365d"
        );

        Assert.Equal(1, json.ExitCode);
        using var report = JsonDocument.Parse(json.Output);
        Assert.Equal(
            "retired",
            report.RootElement.GetProperty("status").GetString()
        );
        Assert.Contains(
            nameof(AuditVerificationIssueKind.RangeRetired),
            report
                .RootElement.GetProperty("issues")
                .EnumerateArray()
                .Select(issue => issue.GetProperty("kind").GetString())
        );
        Assert.Equal(1, text.ExitCode);
        Assert.Contains("Result: RETIRED.", text.Output);
    }

    private async Task<(
        string Bundle,
        string Keys,
        string RetentionKeys
    )> RetiredBundleAsync(long? toSequence = null)
    {
        // The tool checks the retirement time against its own clock, so the
        // retirement happened a month ago.
        await using AuditRetentionFixture f =
            await AuditRetentionTests.RetiredAsync(
                start: DateTimeOffset.UtcNow - TimeSpan.FromDays(400)
            );
        Assert.NotNull(await f.SignHeadAsync());
        return (
            Write("retired.jsonl", await f.ExportAsync(toSequence: toSequence)),
            Write(
                "keys.json",
                JsonSerializer.Serialize(f.Signer.PublicKeys, Web)
            ),
            Write(
                "retention-keys.json",
                JsonSerializer.Serialize(f.RetentionKeys, Web)
            )
        );
    }
}
