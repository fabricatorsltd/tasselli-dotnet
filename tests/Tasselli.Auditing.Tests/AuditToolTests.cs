using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// tasselli-audit: the built tool runs as a process over bundles the real
// AuditExporter produced, so the exit codes and the issue kinds come from the
// shared verifier and not from the tool.
public sealed partial class AuditToolTests : IAsyncLifetime
{
    private static readonly JsonSerializerOptions Web = new(
        JsonSerializerDefaults.Web
    );

    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "tasselli-audit-tool-" + Guid.NewGuid().ToString("N")
    );

    public Task InitializeAsync()
    {
        Directory.CreateDirectory(_directory);
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        Directory.Delete(_directory, recursive: true);
        return Task.CompletedTask;
    }

    [Theory]
    [InlineData("--help")]
    [InlineData("verify", "--help")]
    [InlineData("-h")]
    [Trait("Platform", "true")]
    public async Task HelpPrintsTheUsageAndExitsZero(params string[] args)
    {
        ToolResult result = await RunToolAsync(args);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("tasselli-audit verify <bundle>", result.Output);
        Assert.Contains("--keys", result.Output);
        Assert.Contains("--checkpoints", result.Output);
    }

    [Theory]
    [InlineData]
    [InlineData("check")]
    [InlineData("verify")]
    [InlineData("verify", "a.jsonl", "b.jsonl")]
    [InlineData("verify", "a.jsonl", "--bogus")]
    [InlineData("verify", "a.jsonl", "--keys")]
    [InlineData("verify", "a.jsonl", "--keys", "--json")]
    [InlineData("verify", "a.jsonl", "--keys", "k", "--keys", "k")]
    [InlineData("verify", "a.jsonl", "--json", "--json")]
    public async Task UsageErrorsExitTwo(params string[] args)
    {
        ToolResult result = await RunToolAsync(args);

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("tasselli-audit:", result.Error);
        Assert.Equal("", result.Output);
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task ACleanBundleWithTheTrustedKeysExitsZero()
    {
        BundleData fixture = await SignedBundleAsync();
        string bundle = Write("bundle.jsonl", fixture.Bundle);

        ToolResult text = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            fixture.KeysFile
        );
        Assert.Equal(0, text.ExitCode);
        Assert.Contains("Result: VALID", text.Output);
        Assert.Contains("Chain: Records:default", text.Output);

        ToolResult json = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            fixture.KeysFile,
            "--json"
        );
        Assert.Equal(0, json.ExitCode);
        using var document = JsonDocument.Parse(json.Output);
        JsonElement root = document.RootElement;
        Assert.Equal("valid", root.GetProperty("status").GetString());
        Assert.Equal("file", root.GetProperty("keys").GetString());
        Assert.Equal(3, root.GetProperty("entriesChecked").GetInt64());
        Assert.Equal(0, root.GetProperty("issues").GetArrayLength());
    }

    [Fact]
    public async Task RevealedValuesAreNamedAsNotProven()
    {
        await using AuditFixture fixture = new();
        await fixture.InitializeAsync();
        using (fixture.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = fixture.CreateDbContext();
            db.Add(new AuditBatch { Name = "a", Note = "note-1" });
            await db.SaveChangesAsync();
        }
        await fixture.AddBatchesAsync("b", "c");
        BundleData shown = await ExportedAsync(fixture, reveal: true);
        BundleData plain = await ExportedAsync(fixture);
        const string Notice = "Revealed values: present, not proven";

        ToolResult result = await VerifyAsync(shown.Bundle);
        Assert.Equal(0, result.ExitCode);
        Assert.Contains(Notice, result.Output);
        Assert.DoesNotContain(
            Notice,
            (await VerifyAsync(plain.Bundle)).Output,
            StringComparison.Ordinal
        );
        Assert.Equal(
            1,
            RevealedValues(await VerifyAsync(shown.Bundle, "--json"))
        );
        Assert.Equal(
            0,
            RevealedValues(await VerifyAsync(plain.Bundle, "--json"))
        );

        // A value for a field that holds no protected one.
        ToolResult altered = await VerifyAsync(
            shown.Bundle.Replace(
                "\"revealed\":{\"Note\"",
                "\"revealed\":{\"Name\"",
                StringComparison.Ordinal
            )
        );
        Assert.Equal(1, altered.ExitCode);
        Assert.Contains("Issue: ContentAltered sequence=1", altered.Output);
        Assert.Contains("Result: BROKEN", altered.Output);

        Task<ToolResult> VerifyAsync(string bundle, params string[] more) =>
            RunToolAsync([
                "verify",
                Write("bundle.jsonl", bundle),
                "--keys",
                shown.KeysFile,
                .. more,
            ]);
    }

    // Such an export names the field also where it holds no value.
    [Fact]
    public async Task AnExportWithNothingToRevealNamesNoValues()
    {
        await using AuditFixture fixture = new();
        await fixture.InitializeAsync();
        await fixture.AddBatchesAsync("a", "b", "c");
        BundleData data = await ExportedAsync(fixture, reveal: true);
        Assert.Contains(
            "\"revealed\":{\"Note\":{}}",
            data.Bundle,
            StringComparison.Ordinal
        );
        string bundle = Write("bundle.jsonl", data.Bundle);

        ToolResult text = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            data.KeysFile
        );
        ToolResult json = await RunToolAsync(
            "verify",
            bundle,
            "--keys",
            data.KeysFile,
            "--json"
        );

        Assert.Equal(0, text.ExitCode);
        Assert.DoesNotContain(
            "Revealed values",
            text.Output,
            StringComparison.Ordinal
        );
        Assert.Equal(0, RevealedValues(json));
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AFormat2BundleVerifiesWithTheTool()
    {
        BundleData data = await Format2BundleAsync();
        Assert.Contains(
            "\"payloadVersion\":2",
            data.Bundle,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "\"payloadVersion\":1",
            data.Bundle,
            StringComparison.Ordinal
        );

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", data.Bundle),
            "--keys",
            data.KeysFile,
            "--json"
        );
        Assert.Equal(0, result.ExitCode);
        using var document = JsonDocument.Parse(result.Output);
        Assert.Equal(
            "valid",
            document.RootElement.GetProperty("status").GetString()
        );
        Assert.Equal(
            3,
            document.RootElement.GetProperty("entriesChecked").GetInt64()
        );
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AnAlteredLabelInAFormat2EntryFailsVerification()
    {
        BundleData data = await Format2BundleAsync();
        string altered = data.Bundle.Replace(
            "paid",
            "void",
            StringComparison.Ordinal
        );
        Assert.NotEqual(data.Bundle, altered);

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", altered),
            "--keys",
            data.KeysFile,
            "--json"
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("broken", Status(result));
        Assert.Contains("ContentAltered", IssueKinds(result));
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AnExportOfTheA031FixtureVerifiesWithTheTool()
    {
        await using AuditFixture fixture = AuditUpgradeFixtureTests.Open();
        fixture.Clock.Advance(TimeSpan.FromHours(1));
        // The 0.31.0 checkpoint stops at entry 3: cover the head with the new key.
        Assert.NotNull(await fixture.SignHeadAsync());
        using var output = new MemoryStream();
        await new AuditExporter(
            [fixture.Source],
            [],
            fixture.Clock,
            fixture.Signer
        ).ExportAsync(
            output,
            AuditExportRequest.For(
                AuditStream.Records,
                "default",
                AuditExportFormat.JsonLines
            ),
            default
        );
        string keys = Write(
            "keys.json",
            JsonSerializer.Serialize(fixture.Signer.PublicKeys, Web)
        );

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", Encoding.UTF8.GetString(output.ToArray())),
            "--keys",
            keys,
            "--json"
        );

        Assert.Equal(0, result.ExitCode);
        using var document = JsonDocument.Parse(result.Output);
        Assert.Equal(
            "valid",
            document.RootElement.GetProperty("status").GetString()
        );
        Assert.Equal(
            5,
            document.RootElement.GetProperty("entriesChecked").GetInt64()
        );
    }

    [Fact]
    public async Task ABundleWithoutTrustedKeysIsConsistentButUnauthenticated()
    {
        BundleData fixture = await SignedBundleAsync();
        string bundle = Write("bundle.jsonl", fixture.Bundle);

        ToolResult text = await RunToolAsync("verify", bundle);
        Assert.Equal(1, text.ExitCode);
        Assert.Contains("Issue: Unauthenticated", text.Output);
        Assert.Contains("CONSISTENT BUT NOT AUTHENTICATED", text.Output);
        Assert.Contains("not trusted", text.Output);

        ToolResult json = await RunToolAsync("verify", bundle, "--json");
        Assert.Equal(1, json.ExitCode);
        Assert.Equal("unauthenticated", Status(json));
        Assert.Equal(["Unauthenticated"], IssueKinds(json));
    }

    [Fact]
    public async Task AnAlteredEntryIsReported()
    {
        BundleData fixture = await SignedBundleAsync();
        string altered = fixture.Bundle.Replace(
            "alpha",
            "alphX",
            StringComparison.Ordinal
        );
        Assert.NotEqual(fixture.Bundle, altered);

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", altered),
            "--keys",
            fixture.KeysFile,
            "--json"
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("broken", Status(result));
        Assert.Contains("ContentAltered", IssueKinds(result));
    }

    [Fact]
    public async Task ARemovedTailIsReportedAgainstTheCheckpoint()
    {
        BundleData fixture = await SignedBundleAsync();
        string[] lines = fixture.Bundle.Split(
            '\n',
            StringSplitOptions.RemoveEmptyEntries
        );
        // The last entry and its seal both carry the entry id.
        string withoutLastPair = string.Join(
            '\n',
            lines.Where(line =>
                !line.Contains(fixture.LastEntryId, StringComparison.Ordinal)
            )
        );
        Assert.Equal(lines.Length - 2, withoutLastPair.Split('\n').Length);

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", withoutLastPair + '\n'),
            "--keys",
            fixture.KeysFile,
            "--checkpoints",
            Write("anchors.jsonl", fixture.Bundle),
            "--json"
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("broken", Status(result));
        Assert.Contains("Truncated", IssueKinds(result));
    }

    [Theory]
    [InlineData(3, 6, false)]
    [InlineData(3, 3, true)]
    [InlineData(4, 4, true)]
    public async Task ACutTailIsTruncatedWhateverTheManifestSays(
        long keepTo,
        long manifestTo,
        bool anchors
    )
    {
        BundleData fixture = await SignedBundleAsync(
            "a",
            "b",
            "c",
            "d",
            "e",
            "f"
        );
        var args = new List<string>
        {
            "verify",
            Write(
                "bundle.jsonl",
                AuditFixture.CutBundle(fixture.Bundle, keepTo, manifestTo)
            ),
            "--keys",
            fixture.KeysFile,
            "--json",
        };
        if (anchors)
        {
            args.Add("--checkpoints");
            args.Add(Write("anchors.jsonl", fixture.Bundle));
        }

        ToolResult result = await RunToolAsync([.. args]);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal("broken", Status(result));
        Assert.Contains("Truncated", IssueKinds(result));
    }

    [Theory]
    [InlineData(5, 9, true)]
    [InlineData(5, 9, false)]
    [InlineData(1, 0, true)]
    [InlineData(1, 0, false)]
    public async Task ABundleWithNoEntriesIsNeverValid(
        long from,
        long to,
        bool keys
    )
    {
        BundleData fixture = await SignedBundleAsync();
        string bundle = Write(
            "bundle.jsonl",
            AuditFixture.CutBundle(fixture.Bundle, 0, to, from)
        );
        string[] args = keys
            ? ["verify", bundle, "--keys", fixture.KeysFile]
            : ["verify", bundle];

        ToolResult text = await RunToolAsync(args);
        ToolResult json = await RunToolAsync([.. args, "--json"]);

        Assert.Equal(1, text.ExitCode);
        Assert.DoesNotContain("Result: VALID", text.Output);
        Assert.Equal(1, json.ExitCode);
        Assert.NotEqual("valid", Status(json));
        if (to >= from)
        {
            Assert.Contains("Truncated", IssueKinds(json));
        }
    }

    [Fact]
    public async Task ASealThatCannotBeReadExitsTwo()
    {
        // A range from 2 trusts the first seal's previous hash, which is
        // null here, so the chain hash cannot be recomputed.
        BundleData fixture = await SignedBundleAsync();
        string broken = PreviousHash()
            .Replace(
                AuditFixture.CutBundle(fixture.Bundle, 3, 3, manifestFrom: 2),
                "\"previousHash\":null"
            );
        Assert.NotEqual(fixture.Bundle, broken);

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", broken),
            "--keys",
            fixture.KeysFile
        );

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("cannot verify", result.Error);
        Assert.Equal("", result.Output);
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AKeysFileThatIsAPipeExitsTwo()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        BundleData fixture = await SignedBundleAsync();
        string pipe = Path.Combine(_directory, "keys.fifo");
        using (var mkfifo = Process.Start("mkfifo", pipe))
        {
            await mkfifo.WaitForExitAsync();
            Assert.Equal(0, mkfifo.ExitCode);
        }
        string keys = await File.ReadAllTextAsync(fixture.KeysFile);
        var writer = Task.Run(() =>
        {
            try
            {
                File.WriteAllText(pipe, keys);
            }
            catch (IOException)
            {
                // The tool may close the pipe before everything is written.
            }
        });

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", fixture.Bundle),
            "--keys",
            pipe
        );

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("cannot verify", result.Error);
        await writer.WaitAsync(TimeSpan.FromSeconds(10));
    }

    [Fact]
    public async Task AWrongKeyFailsTheCheckpointSignature()
    {
        BundleData fixture = await SignedBundleAsync();
        using var other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string wrong = JsonSerializer.Serialize(
            new[]
            {
                new
                {
                    keyId = fixture.KeyId,
                    algorithm = fixture.Algorithm,
                    publicKey = Convert.ToBase64String(
                        other.ExportSubjectPublicKeyInfo()
                    ),
                },
            }
        );

        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", fixture.Bundle),
            "--keys",
            Write("wrong-keys.json", wrong),
            "--json"
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("CheckpointSignatureInvalid", IssueKinds(result));
    }

    [Theory]
    [InlineData("this is not json\n")]
    [InlineData("{\"type\":\"entry\"}\n")]
    [InlineData("")]
    public async Task AMalformedBundleExitsTwo(string content)
    {
        ToolResult result = await RunToolAsync(
            "verify",
            Write("bundle.jsonl", content)
        );

        Assert.Equal(2, result.ExitCode);
        Assert.Contains("cannot verify", result.Error);
        Assert.Equal("", result.Output);
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AMissingBundleOrBadSideFilesExitTwo()
    {
        BundleData fixture = await SignedBundleAsync();
        string bundle = Write("bundle.jsonl", fixture.Bundle);

        Assert.Equal(
            2,
            (
                await RunToolAsync("verify", Path.Combine(_directory, "none"))
            ).ExitCode
        );
        Assert.Equal(
            2,
            (
                await RunToolAsync(
                    "verify",
                    bundle,
                    "--keys",
                    Write("empty-keys.json", "[]")
                )
            ).ExitCode
        );
        Assert.Equal(
            2,
            (
                await RunToolAsync(
                    "verify",
                    bundle,
                    "--keys",
                    Write("bad-keys.json", "[{\"keyId\":\"\"}]")
                )
            ).ExitCode
        );
        Assert.Equal(
            2,
            (
                await RunToolAsync(
                    "verify",
                    bundle,
                    "--checkpoints",
                    Write("bad-anchors.jsonl", "not json\n")
                )
            ).ExitCode
        );
    }

    [GeneratedRegex("\"previousHash\":\"[0-9a-f]+\"")]
    private static partial Regex PreviousHash();

    private static string Status(ToolResult result)
    {
        using var document = JsonDocument.Parse(result.Output);
        return document.RootElement.GetProperty("status").GetString()!;
    }

    private static long RevealedValues(ToolResult result)
    {
        using var document = JsonDocument.Parse(result.Output);
        return document.RootElement.GetProperty("revealedValues").GetInt64();
    }

    private static string[] IssueKinds(ToolResult result)
    {
        using var document = JsonDocument.Parse(result.Output);
        return
        [
            .. document
                .RootElement.GetProperty("issues")
                .EnumerateArray()
                .Select(issue => issue.GetProperty("kind").GetString()!),
        ];
    }

    private string Write(string name, string content)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllText(path, content, new UTF8Encoding(false));
        return path;
    }

    // Sealed batches (three by default) with a checkpoint every third entry,
    // exported.
    private async Task<BundleData> SignedBundleAsync(params string[] names)
    {
        await using AuditFixture fixture = new();
        await fixture.InitializeAsync();
        await fixture.AddBatchesAsync(
            names.Length == 0 ? ["alpha", "beta", "gamma"] : names
        );
        return await ExportedAsync(fixture);
    }

    // Two format 1 entries and one format 2 entry, sealed and exported.
    private async Task<BundleData> Format2BundleAsync()
    {
        await using AuditFixture fixture = new();
        await fixture.InitializeAsync();
        await fixture.AddBatchesAsync("alpha", "beta");
        using (fixture.Scope.RunAs(AuditFixture.Staff))
        {
            await using AuditTestContext db = fixture.CreateDbContext();
            db.Add(
                new AuditLedger
                {
                    Status = LedgerStatus.Paid,
                    CustomerId = Guid.NewGuid(),
                    Total = 3m,
                    Memo = "m",
                }
            );
            await db.SaveChangesAsync();
        }
        return await ExportedAsync(fixture);
    }

    private async Task<BundleData> ExportedAsync(
        AuditFixture fixture,
        bool reveal = false
    )
    {
        // The sealer signs at every third entry, so the head is covered.
        await fixture.SealAsync();
        using var output = new MemoryStream();
        await new AuditExporter(
            [fixture.Source],
            [],
            fixture.Clock,
            fixture.Signer,
            protector: AuditFixture.Protector
        ).ExportAsync(
            output,
            AuditExportRequest.For(
                AuditStream.Records,
                "default",
                AuditExportFormat.JsonLines
            ) with
            {
                IncludeProtectedValues = reveal,
            },
            default
        );
        AuditPublicKey key = fixture.Signer.PublicKeys[0];
        string keys = JsonSerializer.Serialize(fixture.Signer.PublicKeys, Web);
        List<AuditEntryRecord> entries = await fixture.EntriesAsync();
        return new BundleData(
            Encoding.UTF8.GetString(output.ToArray()),
            Write("keys.json", keys),
            key.KeyId,
            key.Algorithm,
            entries[^1].Id.ToString("D")
        );
    }

    private static string ToolPath()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                string path = Path.Combine(
                    directory.FullName,
                    "tools",
                    "Tasselli.Auditing.Tool",
                    "bin",
                    "Release",
                    "net10.0",
                    "Tasselli.Auditing.Tool.dll"
                );
                Assert.True(
                    File.Exists(path),
                    "Build the solution first: " + path
                );
                return path;
            }
        }
        throw new InvalidOperationException("Repository root not found.");
    }

    private static async Task<ToolResult> RunToolAsync(params string[] args)
    {
        var start = new ProcessStartInfo(
            Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet"
        )
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        start.ArgumentList.Add(ToolPath());
        foreach (string arg in args)
        {
            start.ArgumentList.Add(arg);
        }
        using var timeout = new CancellationTokenSource(
            TimeSpan.FromSeconds(60)
        );
        using Process process = Process.Start(start)!;
        Task<string> output = process.StandardOutput.ReadToEndAsync(
            timeout.Token
        );
        Task<string> error = process.StandardError.ReadToEndAsync(
            timeout.Token
        );
        await process.WaitForExitAsync(timeout.Token);
        return new ToolResult(process.ExitCode, await output, await error);
    }

    private sealed record BundleData(
        string Bundle,
        string KeysFile,
        string KeyId,
        string Algorithm,
        string LastEntryId
    );

    private sealed record ToolResult(int ExitCode, string Output, string Error);
}
