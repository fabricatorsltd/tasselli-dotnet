using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Tasselli.Detection;
using Tasselli.Detection.AspNetCore;
using Tasselli.Detection.AspNetCore.Drill;
using Tasselli.Detection.Drill;

namespace Tasselli.Integrations.Tests;

// tasselli-drill (design 9, WP-12): the built tool runs as a process against a
// loopback host that carries the real drill middleware and route over a fake
// drill service, so the token the tool builds is verified by the server-side
// verifier. Exit codes, the report on stdout and the rule that the key and
// the token are never printed are checked on every run.
public sealed class DrillToolTests
{
    private static readonly byte[] KeyBytes = [.. DetectionTestTime.Key(130)];

    private static readonly string KeyHex = Convert.ToHexStringLower(KeyBytes);

    private static readonly string KeyBase64 = Convert.ToBase64String(KeyBytes);

    // Help and usage errors.

    [Theory]
    [InlineData("--help")]
    [InlineData("run", "--help")]
    [InlineData("-h")]
    [Trait("Platform", "true")]
    public async Task HelpPrintsTheUsageAndExitsZero(params string[] args)
    {
        ToolResult result = await RunToolAsync(args);

        Assert.Equal(0, result.ExitCode);
        Assert.Contains("tasselli-drill run --url", result.Output);
        Assert.Contains("--key-file", result.Output);
        Assert.Contains("TASSELLI_DRILL_KEY", result.Output);
        Assert.Contains("--timeout", result.Output);
        Assert.Contains("--allow-http", result.Output);
    }

    [Theory]
    [InlineData]
    [InlineData("check")]
    [InlineData("run", "--key-file", "k")]
    [InlineData("run", "--url")]
    [InlineData("run", "--url", "https://example.test", "--bogus")]
    [InlineData(
        "run",
        "--url",
        "https://example.test",
        "--url",
        "https://a.test"
    )]
    [InlineData("run", "--url", "not a url")]
    [InlineData("run", "--url", "ftp://example.test")]
    [InlineData("run", "--url", "https://user:pw@example.test")]
    [InlineData("run", "--url", "https://example.test/?x=1")]
    [InlineData("run", "--url", "http://127.0.0.1:9")]
    [InlineData("run", "--url", "http://192.0.2.1", "--allow-http")]
    [InlineData("run", "--url", "https://example.test", "--run-id", "x")]
    [InlineData(
        "run",
        "--url",
        "https://example.test",
        "--run-id",
        "00000000-0000-0000-0000-000000000000"
    )]
    [InlineData("run", "--url", "https://example.test", "--timeout", "0")]
    [InlineData("run", "--url", "https://example.test", "--timeout", "3601")]
    [InlineData("run", "--url", "https://example.test", "--timeout", "-5")]
    [InlineData("run", "--url", "https://example.test", "--timeout", "abc")]
    public async Task BadArgumentsExitTwoBeforeAnythingIsSent(
        params string[] args
    )
    {
        await using ToolHost host = await ToolHost.StartAsync();

        ToolResult result = await RunToolAsync(args, key: KeyHex);

        Assert.Equal(2, result.ExitCode);
        Assert.Empty(host.Seen);
        Assert.Contains("tasselli-drill:", result.Error);
    }

    [Fact]
    public async Task AKeyAsAnArgumentIsRefusedAndNeverEchoed()
    {
        foreach (
            string[] option in new[]
            {
                new[] { "--key", KeyHex },
                ["--key=" + KeyHex],
                ["--key-value=" + KeyBase64],
                ["--secret=" + KeyHex],
            }
        )
        {
            ToolResult result = await RunToolAsync([
                "run",
                "--url",
                "https://example.test",
                .. option,
            ]);

            Assert.Equal(2, result.ExitCode);
            Assert.DoesNotContain(KeyHex, result.Output);
            Assert.DoesNotContain(KeyBase64, result.Output);
        }
    }

    [Fact]
    public async Task AMissingOrBadKeyExitsTwoWithoutQuotingIt()
    {
        string[] url = ["run", "--url", "https://example.test"];

        ToolResult none = await RunToolAsync(url);
        ToolResult envShort = await RunToolAsync(url, key: "aabbccdd");
        ToolResult envText = await RunToolAsync(url, key: "not a key!");
        ToolResult missing = await RunToolAsync([
            .. url,
            "--key-file",
            Path.Combine(Path.GetTempPath(), "no-such-drill-key"),
        ]);
        using var file = new TempKey("zz-this-is-not-a-key-zz");
        ToolResult garbage = await RunToolAsync([
            .. url,
            "--key-file",
            file.Path,
        ]);
        using var empty = new TempKey("  \n");
        ToolResult blank = await RunToolAsync([
            .. url,
            "--key-file",
            empty.Path,
        ]);

        foreach (ToolResult result in new[] { none, envShort, envText })
        {
            Assert.Equal(2, result.ExitCode);
        }
        Assert.Equal(2, missing.ExitCode);
        Assert.Equal(2, garbage.ExitCode);
        Assert.Equal(2, blank.ExitCode);
        Assert.Contains("TASSELLI_DRILL_KEY", none.Error);
        Assert.DoesNotContain("aabbccdd", envShort.Output);
        Assert.DoesNotContain("not a key!", envText.Output);
        Assert.DoesNotContain("zz-this-is-not-a-key-zz", garbage.Output);
    }

    // A passing run.

    [Fact]
    public async Task APassingRunPrintsTheReportAndExitsZero()
    {
        await using ToolHost host = await ToolHost.StartAsync();
        var run = Guid.NewGuid();
        using var file = new TempKey(KeyHex + "\n");

        ToolResult result = await RunToolAsync(
            [
                "run",
                "--url",
                host.Url,
                "--key-file",
                file.Path,
                "--run-id",
                run.ToString(),
            ],
            host
        );

        Assert.Equal(0, result.ExitCode);
        using var report = JsonDocument.Parse(result.Out);
        JsonElement root = report.RootElement;
        Assert.Equal(run, root.GetProperty("runId").GetGuid());
        Assert.True(root.GetProperty("passed").GetBoolean());
        Assert.Equal(3, root.GetProperty("steps").GetArrayLength());
        JsonElement first = root.GetProperty("steps")[0];
        Assert.Equal(
            "decoy.login.attempt",
            first.GetProperty("rule").GetString()
        );
        Assert.Equal("Passed", first.GetProperty("status").GetString());
        Assert.Contains("PASSED", result.Error);
        Assert.Contains("1 skipped", result.Error);
    }

    [Fact]
    public async Task TheTokenVerifiesAtTheServerAndIsBoundToThatRequest()
    {
        await using ToolHost host = await ToolHost.StartAsync();
        var run = Guid.NewGuid();

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url, "--run-id", run.ToString()],
            host,
            key: KeyHex
        );

        Assert.Equal(0, result.ExitCode);
        SeenRequest request = Assert.Single(host.Seen);
        Assert.Equal("POST", request.Method);
        Assert.Equal(SecurityDrillRegistration.RoutePath, request.Path);
        Assert.StartsWith("application/json", request.ContentType);
        // The run id travels in the body and in the token.
        using var body = JsonDocument.Parse(request.Body);
        Assert.Equal(run, body.RootElement.GetProperty("runId").GetGuid());
        Assert.False(
            body.RootElement.TryGetProperty("includeStaffSteps", out _)
        );
        Assert.True(
            DrillTokenFormat.TryVerify(
                KeyBytes,
                request.Authorization,
                request.Method,
                request.Path,
                request.Body,
                DateTimeOffset.UtcNow,
                out Guid tokenRun,
                out _
            )
        );
        Assert.Equal(run, tokenRun);
        // The same token for another body, path or key does not verify.
        Assert.False(
            DrillTokenFormat.TryVerify(
                KeyBytes,
                request.Authorization,
                request.Method,
                request.Path,
                Encoding.UTF8.GetBytes("{}"),
                DateTimeOffset.UtcNow,
                out _,
                out _
            )
        );
        Assert.False(
            DrillTokenFormat.TryVerify(
                DetectionTestTime.Key(1).ToArray(),
                request.Authorization,
                request.Method,
                request.Path,
                request.Body,
                DateTimeOffset.UtcNow,
                out _,
                out _
            )
        );
        // The real drill route was reached through the real middleware.
        Assert.Equal(run, Assert.Single(host.Runs).RunId);
        Assert.True(host.Runs[0].IncludeStaffSteps);
    }

    [Fact]
    public async Task TwoRunsUseTwoNoncesSoNeitherIsAReplay()
    {
        await using ToolHost host = await ToolHost.StartAsync();

        ToolResult first = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );
        ToolResult second = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(0, first.ExitCode);
        Assert.Equal(0, second.ExitCode);
        Assert.Equal(2, host.Runs.Count);
        Assert.NotEqual(host.Runs[0].RunId, host.Runs[1].RunId);
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task TheKeyComesFromHexOrBase64AndTheFileWinsOverTheVariable()
    {
        await using ToolHost host = await ToolHost.StartAsync();
        string[] args = ["run", "--url", host.Url];

        ToolResult hex = await RunToolAsync(
            args,
            host,
            key: " " + KeyHex + " "
        );
        ToolResult upper = await RunToolAsync(
            args,
            host,
            key: KeyHex.ToUpperInvariant()
        );
        ToolResult base64 = await RunToolAsync(args, host, key: KeyBase64);
        using var good = new TempKey(KeyBase64 + "\r\n");
        ToolResult file = await RunToolAsync(
            [.. args, "--key-file", good.Path],
            host,
            key: "00" + KeyHex[2..]
        );

        Assert.Equal(0, hex.ExitCode);
        Assert.Equal(0, upper.ExitCode);
        Assert.Equal(0, base64.ExitCode);
        Assert.Equal(0, file.ExitCode);
    }

    [Fact]
    public async Task SkippingStaffStepsIsSentInTheBody()
    {
        await using ToolHost host = await ToolHost.StartAsync();

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url, "--skip-staff-steps"],
            host,
            key: KeyHex
        );

        Assert.Equal(0, result.ExitCode);
        Assert.False(Assert.Single(host.Runs).IncludeStaffSteps);
    }

    [Fact]
    public async Task ABasePathIsKeptAndSigned()
    {
        await using ToolHost host = await ToolHost.StartAsync(pathBase: "/app");

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url + "/", "--timeout", "30"],
            host,
            key: KeyHex
        );
        ToolResult wrong = await RunToolAsync(
            ["run", "--url", host.Origin + "/other"],
            host,
            key: KeyHex
        );

        Assert.Equal(0, result.ExitCode);
        Assert.Equal("/app/security/drill", host.Seen[0].Path);
        Assert.Equal(5, wrong.ExitCode);
    }

    [Fact]
    public async Task AWrappedKeyAndBothPrefixesAreAccepted()
    {
        await using ToolHost host = await ToolHost.StartAsync();
        string[] args = ["run", "--url", host.Url];
        // xxd -p wraps at 60 characters.
        string wrapped = string.Join(
            "\n",
            Enumerable
                .Range(0, (KeyHex.Length + 29) / 30)
                .Select(i =>
                    KeyHex.Substring(
                        i * 30,
                        Math.Min(30, KeyHex.Length - i * 30)
                    )
                )
        );

        ToolResult lines = await RunToolAsync(args, host, key: wrapped + "\n");
        ToolResult hex = await RunToolAsync(args, host, key: "hex:" + KeyHex);
        ToolResult base64 = await RunToolAsync(
            args,
            host,
            key: "base64:" + KeyBase64
        );
        ToolResult wrongPrefix = await RunToolAsync(
            args,
            host,
            key: "base64:" + KeyHex
        );
        ToolResult badHex = await RunToolAsync(
            args,
            host,
            key: "hex:" + KeyBase64
        );

        Assert.Equal(0, lines.ExitCode);
        Assert.Equal(0, hex.ExitCode);
        Assert.Equal(0, base64.ExitCode);
        // A prefix forces the encoding: hex text read as base64 is another
        // key, so the host refuses it; base64 text read as hex is no key.
        Assert.Equal(4, wrongPrefix.ExitCode);
        Assert.Equal(2, badHex.ExitCode);
    }

    [Fact]
    public async Task AFailedStepFailsTheRunEvenWhenTheReportSaysPassed()
    {
        await using ToolHost host = await ToolHost.StartAsync(
            intercept: async http =>
            {
                http.Response.ContentType = "application/json";
                await http.Response.WriteAsync(
                    "{\"runId\":\""
                        + Guid.ParseExact(
                                http
                                    .Request.Headers.Authorization.ToString()
                                    .Split(' ')[1][..32],
                                "N"
                            )
                            .ToString("D")
                        + "\",\"passed\":true,\"steps\":[{\"rule\":\"r\",\"status\":\"Failed\"}]}"
                );
                return true;
            }
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("FAILED", result.Error);
    }

    [Fact]
    public async Task AStalledBodyIsCutAtTheDeadlineAndACutConnectionExitsThree()
    {
        await using ToolHost stalled = await ToolHost.StartAsync(
            intercept: async http =>
            {
                http.Response.ContentLength = 1000;
                await http.Response.WriteAsync("{");
                await http.Response.Body.FlushAsync();
                try
                {
                    await Task.Delay(
                        TimeSpan.FromSeconds(30),
                        http.RequestAborted
                    );
                }
                catch (OperationCanceledException) { }
                return true;
            }
        );
        await using ToolHost cut = await ToolHost.StartAsync(
            intercept: async http =>
            {
                http.Response.ContentLength = 1000;
                await http.Response.WriteAsync("{");
                await http.Response.Body.FlushAsync();
                http.Abort();
                return true;
            }
        );

        ToolResult late = await RunToolAsync(
            ["run", "--url", stalled.Url, "--timeout", "1"],
            stalled,
            key: KeyHex
        );
        ToolResult broken = await RunToolAsync(
            ["run", "--url", cut.Url],
            cut,
            key: KeyHex
        );

        Assert.Equal(3, late.ExitCode);
        Assert.Contains("timed out", late.Error);
        Assert.Equal(3, broken.ExitCode);
    }

    [Fact]
    [Trait("Platform", "true")]
    public async Task AKeyFileOpenToOthersWarnsButStillRuns()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        await using ToolHost host = await ToolHost.StartAsync();
        using var open = new TempKey(KeyHex);
        File.SetUnixFileMode(
            open.Path,
            UnixFileMode.UserRead
                | UnixFileMode.UserWrite
                | UnixFileMode.GroupRead
        );
        using var closed = new TempKey(KeyHex);
        File.SetUnixFileMode(
            closed.Path,
            UnixFileMode.UserRead | UnixFileMode.UserWrite
        );
        using var large = new TempKey(new string('a', 5000));

        ToolResult warned = await RunToolAsync(
            ["run", "--url", host.Url, "--key-file", open.Path],
            host
        );
        ToolResult quiet = await RunToolAsync(
            ["run", "--url", host.Url, "--key-file", closed.Path],
            host
        );
        ToolResult tooLarge = await RunToolAsync(
            ["run", "--url", host.Url, "--key-file", large.Path],
            host
        );

        Assert.Equal(0, warned.ExitCode);
        Assert.Contains("accessible to group or others", warned.Error);
        Assert.Equal(0, quiet.ExitCode);
        Assert.DoesNotContain("accessible to group", quiet.Error);
        Assert.Equal(2, tooLarge.ExitCode);
        Assert.Contains("too large", tooLarge.Error);
    }

    // A failing run and the refusals.

    [Fact]
    public async Task AFailedStepExitsOneAndNamesTheStep()
    {
        await using ToolHost host = await ToolHost.StartAsync(report: run =>
            Report(
                run,
                new DrillStepResult(
                    "decoy.login.attempt",
                    DrillStepStatus.Passed,
                    null
                ),
                new DrillStepResult(
                    "honeypot.hits",
                    DrillStepStatus.Failed,
                    "no delivery in 60 s\u001b[31m"
                )
            )
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(1, result.ExitCode);
        using var report = JsonDocument.Parse(result.Out);
        Assert.False(report.RootElement.GetProperty("passed").GetBoolean());
        Assert.Contains("FAILED", result.Error);
        Assert.Contains("honeypot.hits", result.Error);
        Assert.Contains("no delivery in 60 s", result.Error);
        // Server text never reaches the terminal with a control character.
        Assert.DoesNotContain('\u001b', result.Error);
    }

    [Fact]
    public async Task ARunThatPassedNoStepExitsOne()
    {
        // The tool reads the steps too, not only the answer passed.
        await using ToolHost host = await ToolHost.StartAsync(
            report: run => new DrillReport(
                run,
                true,
                [
                    new DrillStepResult(
                        "honeypot.hits",
                        DrillStepStatus.Skipped,
                        "honeypots are not registered"
                    ),
                ]
            )
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(1, result.ExitCode);
        Assert.Contains("FAILED", result.Error);
    }

    [Fact]
    public async Task AWrongKeyExitsFour()
    {
        await using ToolHost host = await ToolHost.StartAsync();

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: Convert.ToHexStringLower([.. DetectionTestTime.Key(5)])
        );

        Assert.Equal(4, result.ExitCode);
        Assert.Empty(host.Runs);
        Assert.Contains("401", result.Error);
    }

    [Fact]
    public async Task AClosedGateExitsFive()
    {
        await using ToolHost host = await ToolHost.StartAsync(
            environment: "Production"
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(5, result.ExitCode);
        Assert.Empty(host.Runs);
        Assert.Contains("404", result.Error);
    }

    [Fact]
    public async Task AGateThatClosesDuringTheRunExitsFive()
    {
        await using ToolHost host = await ToolHost.StartAsync(report: _ =>
            throw DrillGate.Refused()
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(5, result.ExitCode);
        Assert.Single(host.Runs);
        Assert.Contains("404", result.Error);
    }

    [Theory]
    [InlineData(400)]
    [InlineData(413)]
    [InlineData(500)]
    [InlineData(503)]
    [InlineData(204)]
    public async Task AnyOtherAnswerExitsSixAndShowsOnlyTheStatus(int status)
    {
        await using ToolHost host = await ToolHost.StartAsync(
            intercept: async http =>
            {
                http.Response.StatusCode = status;
                await http.Response.WriteAsync("secret-detail-from-server");
                return true;
            }
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(6, result.ExitCode);
        Assert.Contains(
            status.ToString(System.Globalization.CultureInfo.InvariantCulture),
            result.Error
        );
        Assert.DoesNotContain("secret-detail-from-server", result.Output);
    }

    [Fact]
    public async Task ARedirectIsNotFollowed()
    {
        await using ToolHost host = await ToolHost.StartAsync(intercept: http =>
        {
            http.Response.StatusCode = 302;
            http.Response.Headers.Location = "/elsewhere";
            return Task.FromResult(true);
        });

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(6, result.ExitCode);
        Assert.Single(host.Seen);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("{}")]
    [InlineData(
        "{\"runId\":\"00000000-0000-0000-0000-000000000001\",\"passed\":true,\"steps\":[]}"
    )]
    [InlineData(
        "{\"runId\":null,\"passed\":true,\"steps\":[{\"rule\":null,\"status\":\"Passed\"}]}"
    )]
    public async Task AnAnswerThatIsNotAReportOfThisRunExitsSix(string answer)
    {
        await using ToolHost host = await ToolHost.StartAsync(
            intercept: async http =>
            {
                http.Response.ContentType = "application/json";
                await http.Response.WriteAsync(answer);
                return true;
            }
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url],
            host,
            key: KeyHex
        );

        Assert.Equal(6, result.ExitCode);
        Assert.Empty(result.Out);
    }

    [Fact]
    public async Task AnUnreachableHostExitsThree()
    {
        int port;
        using (var listener = new TcpListener(IPAddress.Loopback, 0))
        {
            listener.Start();
            port = ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        ToolResult result = await RunToolAsync(
            [
                "run",
                "--url",
                "http://127.0.0.1:"
                    + port.ToString(
                        System.Globalization.CultureInfo.InvariantCulture
                    ),
                "--allow-http",
            ],
            key: KeyHex
        );

        Assert.Equal(3, result.ExitCode);
        Assert.Contains("connection failed", result.Error);
    }

    [Fact]
    public async Task ASlowHostExitsThreeAtTheTimeout()
    {
        await using ToolHost host = await ToolHost.StartAsync(
            intercept: async http =>
            {
                try
                {
                    await Task.Delay(
                        TimeSpan.FromSeconds(30),
                        http.RequestAborted
                    );
                }
                catch (OperationCanceledException) { }
                return true;
            }
        );

        ToolResult result = await RunToolAsync(
            ["run", "--url", host.Url, "--timeout", "1"],
            host,
            key: KeyHex
        );

        Assert.Equal(3, result.ExitCode);
        Assert.Contains("timed out", result.Error);
    }

    // The tool process.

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
                    "Tasselli.Detection.Drill.Tool",
                    "bin",
                    "Release",
                    "net10.0",
                    "Tasselli.Detection.Drill.Tool.dll"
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

    // Runs tasselli-drill with the key in TASSELLI_DRILL_KEY (when given). Whatever the
    // scenario, the key in any encoding and every token the host saw must be
    // absent from both output streams.
    private static async Task<ToolResult> RunToolAsync(
        string[] args,
        ToolHost? host = null,
        string? key = null
    )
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
        if (host is not null)
        {
            // The loopback host speaks http.
            start.ArgumentList.Add("--allow-http");
        }
        start.Environment.Remove("TASSELLI_DRILL_KEY");
        if (key is not null)
        {
            start.Environment["TASSELLI_DRILL_KEY"] = key;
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
        var result = new ToolResult(
            process.ExitCode,
            await output,
            await error
        );
        foreach (
            string secret in new[]
            {
                KeyHex,
                KeyHex.ToUpperInvariant(),
                KeyBase64,
            }
        )
        {
            Assert.DoesNotContain(secret, result.Output);
        }
        foreach (SeenRequest request in host?.Seen ?? [])
        {
            if (request.Authorization is { Length: > 0 } token)
            {
                Assert.DoesNotContain(token, result.Output);
                Assert.DoesNotContain(token.Split(' ')[1], result.Output);
            }
        }
        return result;
    }

    private static DrillReport Report(
        Guid run,
        params DrillStepResult[] steps
    ) =>
        new(
            run,
            steps.All(step => step.Status != DrillStepStatus.Failed),
            [.. steps]
        );

    private sealed record ToolResult(int ExitCode, string Out, string Error)
    {
        public string Output => Out + "\n" + Error;
    }

    private sealed record SeenRequest(
        string Method,
        string Path,
        string? ContentType,
        string? Authorization,
        byte[] Body
    );

    private sealed class TempKey : IDisposable
    {
        public string Path { get; }

        public TempKey(string content)
        {
            Path = System.IO.Path.Combine(
                System.IO.Path.GetTempPath(),
                "drill-key-" + Guid.NewGuid().ToString("N")
            );
            File.WriteAllText(Path, content);
        }

        public void Dispose() => File.Delete(Path);
    }

    private sealed class FakeDrill(Func<Guid, DrillReport> report)
        : ISecurityDrill
    {
        public ConcurrentQueue<DrillRequest> Requests { get; } = new();

        public Task<DrillReport> RunAsync(
            DrillRequest request,
            HttpClient client,
            CancellationToken cancellationToken
        )
        {
            Requests.Enqueue(request);
            return Task.FromResult(report(request.RunId));
        }
    }

    // The real drill middleware and route behind Kestrel on a loopback port.
    private sealed class ToolHost : IAsyncDisposable
    {
        private readonly WebApplication _app;
        private readonly FakeDrill _drill;

        public ConcurrentQueue<SeenRequest> SeenQueue { get; } = new();

        public IReadOnlyList<SeenRequest> Seen => [.. SeenQueue];

        public IReadOnlyList<DrillRequest> Runs => [.. _drill.Requests];

        public string Origin { get; }

        public string Url { get; }

        private ToolHost(WebApplication app, FakeDrill drill, string pathBase)
        {
            _app = app;
            _drill = drill;
            Origin = app
                .Services.GetRequiredService<IServer>()
                .Features.Get<IServerAddressesFeature>()!
                .Addresses.Single()
                .Replace("localhost", "127.0.0.1", StringComparison.Ordinal);
            Url = Origin + pathBase;
        }

        public static async Task<ToolHost> StartAsync(
            string environment = "Development",
            string pathBase = "",
            Func<Guid, DrillReport>? report = null,
            Func<HttpContext, Task<bool>>? intercept = null
        )
        {
            var drill = new FakeDrill(
                report
                    ?? (
                        run =>
                            Report(
                                run,
                                new DrillStepResult(
                                    "decoy.login.attempt",
                                    DrillStepStatus.Passed,
                                    null
                                ),
                                new DrillStepResult(
                                    "honeypot.hits",
                                    DrillStepStatus.Passed,
                                    null
                                ),
                                new DrillStepResult(
                                    "decoy.staff.impersonation",
                                    DrillStepStatus.Skipped,
                                    "no staff source"
                                )
                            )
                    )
            );
            IOptions<DrillOptions> options = Options.Create(
                new DrillOptions { Enabled = true, Key = [.. KeyBytes] }
            );
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.WebHost.UseUrls("http://127.0.0.1:0");
            builder.Logging.ClearProviders();
            builder.Services.AddSingleton(
                new DrillGateState(
                    options,
                    new SecurityDrillTests.FakeEnvironment(environment)
                )
            );
            builder.Services.AddSingleton(
                new DrillReplayMemory(TimeProvider.System)
            );
            builder.Services.AddSingleton(
                new DrillNetwork(TimeProvider.System)
            );
            builder.Services.AddSingleton(
                new DrillLoopback(_ => new HttpClient())
            );
            builder.Services.AddSingleton<ISecurityDrill>(drill);
            builder.Services.AddSingleton(TimeProvider.System);
            WebApplication app = builder.Build();
            ToolHost? host = null;
            if (pathBase.Length > 0)
            {
                app.UsePathBase(pathBase);
            }
            app.Use(
                async (http, next) =>
                {
                    http.Request.EnableBuffering();
                    using var copy = new MemoryStream();
                    await http.Request.Body.CopyToAsync(copy);
                    http.Request.Body.Position = 0;
                    host!.SeenQueue.Enqueue(
                        new SeenRequest(
                            http.Request.Method,
                            http.Request.PathBase + http.Request.Path,
                            http.Request.ContentType,
                            http.Request.Headers.Authorization.ToString(),
                            copy.ToArray()
                        )
                    );
                    if (intercept is not null && await intercept(http))
                    {
                        return;
                    }
                    await next(http);
                }
            );
            app.UseMiddleware<DrillMiddleware>();
            app.UseRouting();
            app.MapPost(
                SecurityDrillRegistration.RoutePath,
                DrillRoute.RunAsync
            );
            await app.StartAsync();
            host = new ToolHost(app, drill, pathBase);
            return host;
        }

        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }
}
