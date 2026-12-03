using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace Tasselli.Integrations.Tests;

public sealed class AuditTool031Tests : IDisposable
{
    private static readonly JsonSerializerOptions Web = new(
        JsonSerializerDefaults.Web
    );

    private readonly string _directory = Path.Combine(
        Path.GetTempPath(),
        "tasselli-audit-031-" + Guid.NewGuid().ToString("N")
    );

    public AuditTool031Tests() => Directory.CreateDirectory(_directory);

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Tool031Fact]
    public async Task A031ToolIgnoresTheOriginOfARetiredBundle()
    {
        await using AuditRetentionFixture f =
            await AuditRetentionTests.RetiredAsync(
                start: DateTimeOffset.UtcNow - TimeSpan.FromDays(400)
            );
        Assert.NotNull(await f.SignHeadAsync());
        string keys = Write(
            "keys.json",
            JsonSerializer.Serialize(f.Signer.PublicKeys, Web)
        );
        string bundle = Write("retired.jsonl", await f.ExportAsync());

        (int code, string output) = await RunAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--json"
        );

        // The 0.31 tool reads fromSequence 8 and trusts the checkpoint at 7
        // as the start of a partial export: it says valid without checking
        // the retirement, its signature or its time.
        Assert.Equal(0, code);
        using var report = JsonDocument.Parse(output);
        Assert.Equal(
            "valid",
            report.RootElement.GetProperty("status").GetString()
        );
        Assert.False(
            report.RootElement.TryGetProperty("retiredThrough", out _)
        );
    }

    [Tool031Fact]
    public async Task A031ToolReportsAFullyRetiredBundleAsInvalid()
    {
        await using var f = new AuditRetentionFixture(
            start: DateTimeOffset.UtcNow - TimeSpan.FromDays(400)
        );
        await f.InitializeAsync();
        await f.WriteAndSealAsync(7);
        f.Advance(AuditRetentionFixture.Year + TimeSpan.FromDays(1));
        (Tasselli.Application.Auditing.AuditRetirement? retired, _) =
            await f.RetireAsync();
        Assert.Equal(7, retired!.ThroughSequence);
        string keys = Write(
            "keys.json",
            JsonSerializer.Serialize(f.Signer.PublicKeys, Web)
        );
        string bundle = Write("fully-retired.jsonl", await f.ExportAsync());

        (int code, string output) = await RunAsync(
            "verify",
            bundle,
            "--keys",
            keys,
            "--json"
        );

        // No entries: a 0.31 tool never calls it valid.
        Assert.Equal(1, code);
        using var report = JsonDocument.Parse(output);
        Assert.NotEqual(
            "valid",
            report.RootElement.GetProperty("status").GetString()
        );
    }

    private string Write(string name, string content)
    {
        string path = Path.Combine(_directory, name);
        File.WriteAllText(path, content, new UTF8Encoding(false));
        return path;
    }

    private static async Task<(int Code, string Output)> RunAsync(
        params string[] args
    )
    {
        var start = new ProcessStartInfo(
            Environment.GetEnvironmentVariable(Tool031FactAttribute.Variable)!
        )
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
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
        return (process.ExitCode, await output + await error);
    }
}

// Runs when TASSELLI_AUDIT_TOOL_031 names the tasselli-audit 0.31.0
// executable (dotnet tool install Tasselli.Auditing.Tool --version 0.31.0
// --tool-path <dir>). It pins what a 0.31 tool says about a 0.32 bundle of a
// retired chain, the statement the release notes make.
internal sealed class Tool031FactAttribute : FactAttribute
{
    public const string Variable = "TASSELLI_AUDIT_TOOL_031";

    public Tool031FactAttribute()
    {
        if (
            string.IsNullOrWhiteSpace(
                Environment.GetEnvironmentVariable(Variable)
            )
        )
        {
            Skip =
                "Set " + Variable + " to a tasselli-audit 0.31.0 executable.";
        }
    }
}
