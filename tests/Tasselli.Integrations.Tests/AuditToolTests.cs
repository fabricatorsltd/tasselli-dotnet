using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Tasselli.Application.Auditing;
using Tasselli.Auditing;
using Tasselli.Auditing.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

// tasselli-audit: the built tool runs as a process over bundles the real
// AuditExporter produced, so the exit codes and the issue kinds come from the
// shared verifier and not from the tool.
public sealed class AuditToolTests : IAsyncLifetime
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

    private static string Status(ToolResult result)
    {
        using var document = JsonDocument.Parse(result.Output);
        return document.RootElement.GetProperty("status").GetString()!;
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

    // Three sealed batches with a checkpoint at the head, exported.
    private async Task<BundleData> SignedBundleAsync()
    {
        await using AuditFixture fixture = new();
        await fixture.InitializeAsync();
        await fixture.AddBatchesAsync("alpha", "beta", "gamma");
        // The sealer signs at every third entry, so the head is covered.
        await fixture.SealAsync();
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
