using System.Collections.Concurrent;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using MimeKit;
using Tasselli.Application.Mailing;

namespace Tasselli.Integrations.Tests;

internal sealed record GraphCall(
    string Step,
    string Method,
    string Path,
    string Query,
    string Authorization,
    string ContentRange,
    byte[] Body
);

internal sealed record GraphReply(int Status, string? Json = null)
{
    public bool Abort { get; init; }
    public bool Hold { get; init; }

    /// <summary>
    /// Sends the status and part of the body before Abort or Hold.
    /// </summary>
    public bool Truncated { get; init; }
    public string? Location { get; init; }
}

/// <summary>
/// A loopback Graph that keeps drafts, Sent Items and upload sessions, and
/// lets a test replace the answer to any step.
/// </summary>
internal sealed class LargeGraphServer : IAsyncDisposable
{
    public const string SendRequestId = "acfe1588-7469-4b15-97c2-fbe205eb8b83";
    public const string LookupRequestId =
        "5d0b2f3e-6f6f-4d11-8a4e-5a0f0b6b9c11";
    public const string SessionToken = "SESSION-TOKEN-CANARY";

    private readonly WebApplication _app;
    private readonly Dictionary<string, MemoryStream> _uploads = [];
    private int _drafts;

    public ConcurrentQueue<GraphCall> Calls { get; } = new();
    public TaskCompletionSource Held { get; } =
        new(TaskCreationOptions.RunContinuationsAsynchronously);
    public List<string> Leftovers { get; } = [];
    public bool InSentItems { get; set; }
    public string? InternetMessageId { get; set; }
    public bool IsDraft { get; set; } = true;
    public Func<string, string>? UploadUrl { get; set; }
    public Func<GraphCall, GraphReply?>? Override { get; set; }
    public List<byte[]> Uploaded { get; } = [];
    public string? DraftMime { get; private set; }
    public string Authority => new Uri(_app.Urls.Single()).Authority;
    public Uri Root => new(_app.Urls.Single() + "/v1.0/");
    public string Steps => string.Join(",", Calls.Select(call => call.Step));

    private LargeGraphServer(WebApplication app) => _app = app;

    public static async Task<LargeGraphServer> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        var server = new LargeGraphServer(builder.Build());
        server._app.Run(server.HandleAsync);
        await server._app.StartAsync();
        return server;
    }

    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
    }

    /// <summary>
    /// Bytes that start with the PDF signature and do not compress.
    /// </summary>
    public static MailAttachment Pdf(string name, int size)
    {
        byte[] bytes = new byte[size];
        RandomNumberGenerator.Fill(bytes);
        "%PDF-"u8.CopyTo(bytes);
        return MailAttachment.FromContent(
            name,
            "application/pdf",
            ImmutableCollectionsMarshal.AsImmutableArray(bytes)
        );
    }

    private static string Step(string method, string path)
    {
        string tail = path[path.IndexOf("/users/", StringComparison.Ordinal)..];
        return method switch
        {
            "GET"
                when tail.EndsWith(
                    "/mailFolders/drafts/messages",
                    StringComparison.Ordinal
                ) => "list drafts",
            "GET"
                when tail.EndsWith(
                    "/mailFolders/sentitems/messages",
                    StringComparison.Ordinal
                ) => "lookup sent",
            "DELETE" => "delete draft",
            "POST" when tail.EndsWith("/sendMail", StringComparison.Ordinal) =>
                "sendMail",
            "POST" when tail.EndsWith("/send", StringComparison.Ordinal) =>
                "send",
            "POST"
                when tail.EndsWith(
                    "/createUploadSession",
                    StringComparison.Ordinal
                ) => "create session",
            "POST"
                when tail.EndsWith("/attachments", StringComparison.Ordinal) =>
                "add attachment",
            "POST" => "create draft",
            _ => "?",
        };
    }

    private async Task HandleAsync(HttpContext context)
    {
        string path = context.Request.Path.Value!;
        string method = context.Request.Method;
        using var body = new MemoryStream();
        await context.Request.Body.CopyToAsync(body, context.RequestAborted);
        bool upload = path.StartsWith("/upload/", StringComparison.Ordinal);
        var call = new GraphCall(
            upload
                ? method == "PUT"
                    ? "upload"
                    : "cancel session"
                : Step(method, path),
            method,
            path,
            context.Request.QueryString.Value ?? "",
            context.Request.Headers.Authorization.ToString(),
            context.Request.Headers.ContentRange.ToString(),
            body.ToArray()
        );
        Calls.Enqueue(call);
        GraphReply reply = Override?.Invoke(call) ?? Default(call, context);
        if (reply.Truncated)
        {
            context.Response.StatusCode = reply.Status;
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                "{\"id\":",
                context.RequestAborted
            );
            await context.Response.Body.FlushAsync(context.RequestAborted);
        }
        if (reply.Abort)
        {
            context.Abort();
            return;
        }
        if (reply.Hold)
        {
            Held.TrySetResult();
            await Task.Delay(Timeout.InfiniteTimeSpan, context.RequestAborted);
        }
        context.Response.StatusCode = reply.Status;
        context.Response.Headers.RequestId = call.Step switch
        {
            "lookup sent" => LookupRequestId,
            _ => SendRequestId,
        };
        if (reply.Status is 429 or 503)
        {
            context.Response.Headers.RetryAfter = "30";
        }
        if (reply.Location is not null)
        {
            context.Response.Headers.Location = reply.Location;
        }
        if (reply.Json is not null)
        {
            context.Response.ContentType = "application/json";
            await context.Response.WriteAsync(
                reply.Json,
                context.RequestAborted
            );
        }
    }

    private GraphReply Default(GraphCall call, HttpContext context)
    {
        switch (call.Step)
        {
            case "list drafts":
                return Ok(Ids(Leftovers));
            case "lookup sent":
                return Ok(Ids(InSentItems ? ["sent-1"] : []));
            case "delete draft":
                Leftovers.RemoveAll(id =>
                    call.Path.EndsWith("/" + id, StringComparison.Ordinal)
                );
                return new(204);
            case "create draft":
                DraftMime = System.Text.Encoding.ASCII.GetString(call.Body);
                using (
                    var mime = MimeMessage.Load(
                        new MemoryStream(Convert.FromBase64String(DraftMime))
                    )
                )
                {
                    string id = InternetMessageId ?? "<" + mime.MessageId + ">";
                    string draft = IsDraft ? "true" : "false";
                    return new(
                        201,
                        $$"""{"id":"draft-{{++_drafts}}","isDraft":{{draft}},"""
                            + $$""" "internetMessageId":"{{id}}"}"""
                    );
                }
            case "add attachment":
                return new(201, "{}");
            case "create session":
                string baseUrl = _app.Urls.Single() + "/upload/session-1";
                string url = UploadUrl?.Invoke(baseUrl)
                    ?? baseUrl + "?token=" + SessionToken;
                _uploads["/upload/session-1"] = new();
                return new(201, $$"""{"uploadUrl":"{{url}}"}""");
            case "upload":
                return Upload(call);
            case "cancel session":
                return new(204);
            case "send" or "sendMail":
                return new(202);
            default:
                return new(500);
        }
    }

    private GraphReply Upload(GraphCall call)
    {
        // Content-Range: bytes first-last/total
        string[] range = call.ContentRange["bytes ".Length..].Split('-', '/');
        long last = long.Parse(range[1], CultureInfo.InvariantCulture);
        long total = long.Parse(range[2], CultureInfo.InvariantCulture);
        MemoryStream stream = _uploads[call.Path];
        stream.Write(call.Body);
        if (last + 1 < total)
        {
            return new(200, $$"""{"nextExpectedRanges":["{{last + 1}}-"]}""");
        }
        Uploaded.Add(stream.ToArray());
        return new(201);
    }

    private static GraphReply Ok(string json) => new(200, json);

    private static string Ids(IEnumerable<string> ids) =>
        "{\"value\":["
        + string.Join(",", ids.Select(id => "{\"id\":\"" + id + "\"}"))
        + "]}";
}
