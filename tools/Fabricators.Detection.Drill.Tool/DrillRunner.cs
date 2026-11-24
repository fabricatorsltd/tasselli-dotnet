using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Fabricators.Detection.Drill.Tool;

// Runs one drill: reads the key, builds the request-bound token, posts the
// run body and turns the answer into a report and an exit code. The key and
// the token are never written anywhere, and no text of a server answer other
// than the report's own rule names, statuses and reasons is shown.
internal static class DrillRunner
{
    public const string RoutePath = "/security/drill";
    public const string KeyVariable = "FAB_DRILL_KEY";

    private const int MinimumKeyBytes = 32;
    private const int MaximumKeyFileBytes = 4096;
    private const int MaximumReportBytes = 1024 * 1024;

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    )
    {
        WriteIndented = true,
    };

    public static async Task<int> ExecuteAsync(
        IReadOnlyList<string> args,
        Func<string, string?> environment,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        if (
            !DrillArguments.TryParse(
                args,
                out DrillArguments? arguments,
                out string? error,
                out bool help
            )
        )
        {
            await stderr.WriteLineAsync("fab-drill: " + error);
            await stderr.WriteLineAsync("Try: fab-drill --help");
            return ExitCodes.Usage;
        }
        if (help)
        {
            await stdout.WriteLineAsync(DrillArguments.Usage);
            return ExitCodes.Passed;
        }
        byte[]? key = await ReadKeyAsync(
            arguments!.KeyFile,
            environment,
            stderr,
            cancellationToken
        );
        if (key is null)
        {
            return ExitCodes.Usage;
        }
        try
        {
            return await SendAsync(
                arguments,
                key,
                stdout,
                stderr,
                cancellationToken
            );
        }
        finally
        {
            Array.Clear(key);
        }
    }

    // The key bytes, or null after a message that never quotes the content.
    private static async Task<byte[]?> ReadKeyAsync(
        string? keyFile,
        Func<string, string?> environment,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        string? text;
        if (keyFile is not null)
        {
            try
            {
                var info = new FileInfo(keyFile);
                if (info.Length > MaximumKeyFileBytes)
                {
                    await stderr.WriteLineAsync(
                        "fab-drill: the key file is too large."
                    );
                    return null;
                }
                text = await File.ReadAllTextAsync(
                    keyFile,
                    Encoding.UTF8,
                    cancellationToken
                );
            }
            catch (Exception error)
                when (error
                        is IOException
                            or UnauthorizedAccessException
                            or ArgumentException
                            or NotSupportedException
                )
            {
                await stderr.WriteLineAsync(
                    "fab-drill: the key file cannot be read."
                );
                return null;
            }
        }
        else
        {
            text = environment(KeyVariable);
            if (string.IsNullOrWhiteSpace(text))
            {
                await stderr.WriteLineAsync(
                    "fab-drill: no key: use --key-file or set "
                        + KeyVariable
                        + "."
                );
                return null;
            }
        }
        byte[]? key = DecodeKey(text);
        if (key is null)
        {
            await stderr.WriteLineAsync(
                "fab-drill: the key must be hex or base64 text of at least "
                    + MinimumKeyBytes.ToString(CultureInfo.InvariantCulture)
                    + " bytes."
            );
        }
        return key;
    }

    // Hex when the text is all hex digits of even length, else base64.
    private static byte[]? DecodeKey(string text)
    {
        string trimmed = text.Trim();
        byte[]? key = null;
        if (
            trimmed.Length % 2 == 0
            && trimmed.All(char.IsAsciiHexDigit)
            && trimmed.Length > 0
        )
        {
            key = Convert.FromHexString(trimmed);
        }
        else
        {
            byte[] buffer = new byte[trimmed.Length * 3 / 4 + 3];
            if (Convert.TryFromBase64String(trimmed, buffer, out int written))
            {
                key = buffer[..written];
            }
            Array.Clear(buffer);
        }
        if (key is not null && key.Length < MinimumKeyBytes)
        {
            Array.Clear(key);
            return null;
        }
        return key;
    }

    private static async Task<int> SendAsync(
        DrillArguments arguments,
        byte[] key,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        var builder = new UriBuilder(arguments.BaseUrl)
        {
            Path = arguments.BaseUrl.AbsolutePath.TrimEnd('/') + RoutePath,
        };
        Uri target = builder.Uri;
        byte[] body = JsonSerializer.SerializeToUtf8Bytes(
            new RunBody(
                arguments.RunId,
                arguments.IncludeStaffSteps ? null : false
            ),
            Json
        );
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
        };
        using var client = new HttpClient(handler)
        {
            Timeout = arguments.Timeout,
        };
        using var request = new HttpRequestMessage(HttpMethod.Post, target)
        {
            Content = new ByteArrayContent(body),
        };
        request.Content.Headers.ContentType = new MediaTypeHeaderValue(
            "application/json"
        );
        request.Headers.TryAddWithoutValidation(
            "Authorization",
            DrillTokenFormat.Create(
                key,
                "POST",
                target.PathAndQuery,
                body,
                arguments.RunId,
                DateTimeOffset.UtcNow
            )
        );
        try
        {
            using HttpResponseMessage response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken
            );
            return await HandleAsync(
                response,
                arguments.RunId,
                stdout,
                stderr,
                cancellationToken
            );
        }
        catch (Exception error)
            when (error is HttpRequestException or OperationCanceledException)
        {
            // The message of a network error can quote the address, never
            // the headers; still only a class is shown.
            string reason =
                cancellationToken.IsCancellationRequested ? "interrupted"
                : error is OperationCanceledException
                    ? "timed out after "
                        + ((int)arguments.Timeout.TotalSeconds).ToString(
                            CultureInfo.InvariantCulture
                        )
                        + " s"
                : "the host cannot be reached";
            await stderr.WriteLineAsync("fab-drill: " + reason + ".");
            return ExitCodes.Network;
        }
    }

    private static async Task<int> HandleAsync(
        HttpResponseMessage response,
        Guid runId,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken cancellationToken
    )
    {
        switch (response.StatusCode)
        {
            case HttpStatusCode.OK:
                break;
            case HttpStatusCode.Unauthorized:
                await stderr.WriteLineAsync(
                    "fab-drill: the host refused the token (401): wrong key, "
                        + "a clock more than 5 minutes off, or a replay."
                );
                return ExitCodes.Unauthorized;
            case HttpStatusCode.NotFound:
                await stderr.WriteLineAsync(
                    "fab-drill: no drill here (404): the gate is closed for "
                        + "this environment or the URL is wrong."
                );
                return ExitCodes.GateClosed;
            default:
                await stderr.WriteLineAsync(
                    "fab-drill: unexpected answer "
                        + ((int)response.StatusCode).ToString(
                            CultureInfo.InvariantCulture
                        )
                        + "."
                );
                return ExitCodes.Unexpected;
        }
        Report? report = await ReadReportAsync(response, cancellationToken);
        if (report is null || report.RunId != runId)
        {
            await stderr.WriteLineAsync(
                "fab-drill: the answer is not a report of this run."
            );
            return ExitCodes.Unexpected;
        }
        await stdout.WriteLineAsync(JsonSerializer.Serialize(report, Json));
        await stderr.WriteLineAsync(Summary(report));
        foreach (Step step in report.Steps.Where(NeedsAttention))
        {
            await stderr.WriteLineAsync(
                "  "
                    + Clean(step.Status, 16)
                    + " "
                    + Clean(step.Rule, 64)
                    + (
                        step.Reason is null
                            ? ""
                            : ": " + Clean(step.Reason, 200)
                    )
            );
        }
        return report.Passed ? ExitCodes.Passed : ExitCodes.Failed;
    }

    // At most MaximumReportBytes, parsed into the tool's own shape.
    private static async Task<Report?> ReadReportAsync(
        HttpResponseMessage response,
        CancellationToken cancellationToken
    )
    {
        await using Stream stream = await response.Content.ReadAsStreamAsync(
            cancellationToken
        );
        using var buffer = new MemoryStream();
        byte[] chunk = new byte[8192];
        int read;
        while (
            (read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken))
            > 0
        )
        {
            if (buffer.Length + read > MaximumReportBytes)
            {
                return null;
            }
            await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
        }
        try
        {
            WireReport? wire = JsonSerializer.Deserialize<WireReport>(
                buffer.ToArray(),
                Json
            );
            if (
                wire is not { Passed: { } passed, Steps: { } steps }
                || steps.Any(step => step.Rule is null || step.Status is null)
            )
            {
                return null;
            }
            return new Report(
                wire.RunId,
                passed,
                [
                    .. steps.Select(step => new Step(
                        step.Rule!,
                        step.Status!,
                        step.Reason
                    )),
                ]
            );
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static bool NeedsAttention(Step step) =>
        !string.Equals(step.Status, "Passed", StringComparison.Ordinal);

    private static string Summary(Report report)
    {
        int Count(string status) =>
            report.Steps.Count(step =>
                string.Equals(step.Status, status, StringComparison.Ordinal)
            );
        return "fab-drill: "
            + (report.Passed ? "PASSED" : "FAILED")
            + ", "
            + report.Steps.Count.ToString(CultureInfo.InvariantCulture)
            + " steps ("
            + Count("Passed").ToString(CultureInfo.InvariantCulture)
            + " passed, "
            + Count("Skipped").ToString(CultureInfo.InvariantCulture)
            + " skipped, "
            + Count("Failed").ToString(CultureInfo.InvariantCulture)
            + " failed), run "
            + report.RunId.ToString("D", CultureInfo.InvariantCulture);
    }

    // Server text on a terminal: no control characters, bounded length.
    private static string Clean(string value, int limit)
    {
        var text = new StringBuilder(Math.Min(value.Length, limit));
        foreach (char c in value.Take(limit))
        {
            text.Append(char.IsControl(c) ? '?' : c);
        }
        return text.ToString();
    }

    private sealed record RunBody(
        Guid RunId,
        [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
            bool? IncludeStaffSteps
    )
    {
        public override string ToString() => "[drill run body]";
    }

    private sealed record WireReport(
        Guid RunId,
        bool? Passed,
        List<WireStep>? Steps
    )
    {
        public override string ToString() => "[drill report]";
    }

    private sealed record WireStep(string? Rule, string? Status, string? Reason)
    {
        public override string ToString() => "[drill step]";
    }

    private sealed record Report(Guid RunId, bool Passed, List<Step> Steps)
    {
        public override string ToString() => "[drill report]";
    }

    private sealed record Step(string Rule, string Status, string? Reason)
    {
        public override string ToString() => "[drill step]";
    }
}
