using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Mailing;
using Tasselli.Mailing.MicrosoftGraph;

namespace Tasselli.Integrations.Tests;

/// <summary>The suite against the Graph reader and a loopback Graph.</summary>
public sealed class GraphMailboxReaderContractTests : MailboxReaderContractTests
{
    protected override async Task<MailboxReaderHarness> CreateHarnessAsync() =>
        await GraphMailboxServer.StartAsync();
}

/// <summary>One request as it arrived, with its path and parameters decoded.</summary>
internal sealed record GraphReadCall(
    string Target,
    IReadOnlyList<string> Path,
    IReadOnlyDictionary<string, string> Query,
    string Prefer,
    string Authorization
)
{
    public string Last => Path[^1];
    public bool IsDelta => Last == "delta" && Path.Contains("messages");
}

internal sealed record GraphReadReply(int Status, string Body)
{
    public string? Location { get; init; }

    /// <summary>Closes the connection after a part of the body.</summary>
    public bool Abort { get; init; }

    /// <summary>Sends the status and never the body.</summary>
    public bool Hang { get; init; }

    public static GraphReadReply Ok(JsonNode body) =>
        new(200, body.ToJsonString());

    public static GraphReadReply Error(int status, string code) =>
        new(
            status,
            new JsonObject
            {
                ["error"] = new JsonObject
                {
                    ["code"] = code,
                    ["message"] = "SERVER-TEXT-CANARY",
                },
            }.ToJsonString()
        );
}

internal sealed class GraphFile
{
    public required string Id { get; init; }
    public string Type { get; init; } = "#microsoft.graph.fileAttachment";
    public string? ItemType { get; init; }
    public string Content { get; init; } = "content";

    /// <summary>Graph declares more than the bytes it sends.</summary>
    public long Size => Content.Length + 43;
}

internal sealed class GraphStored(TestMail mail, string folderId, string id)
{
    public TestMail Mail { get; } = mail;
    public string FolderId { get; set; } = folderId;
    public string Id { get; } = id;
    public List<GraphFile> Files { get; } =
    [new() { Id = "AAMkAttachment=", Content = mail.Attachment }];
}

/// <summary>
/// A loopback Graph mailbox with the habits of the real one: the delta query
/// repeats messages, gives empty pages and entries that are no messages, a
/// message opens through any folder, and only its parentFolderId says where it
/// is.
/// </summary>
internal sealed class GraphMailboxServer : MailboxReaderHarness
{
    public const string Token = "runtime-token-canary";
    private const string Mailbox = "mailbox@example.test";

    private readonly WebApplication _app;
    private readonly List<GraphMailboxClient> _clients = [];
    private readonly List<(string Id, string Name, string? Parent)> _folders =
    [];
    private readonly Dictionary<string, List<GraphStored>> _arrivals = [];
    private int _created;
    private int _generation = 1;
    private int _requests;
    private int _changes;
    private int _open;

    public List<GraphStored> Messages { get; } = [];
    public ConcurrentQueue<GraphReadCall> Calls { get; } = new();
    public Func<GraphReadCall, GraphReadReply?>? Override { get; set; }
    public Uri Root => new(_app.Urls.Single() + "/v1.0/");

    public override MailConnection Connection { get; } =
        new(
            "fixture",
            1,
            MailProvider.MicrosoftGraph,
            MailboxOwnership.Service,
            MailAuthentication.ApplicationOAuth,
            Mailbox,
            MailCapability.None,
            []
        );
    public override MailboxRestart LostPosition => MailboxRestart.CursorExpired;
    public override int Requests => _requests;
    public override int OpenConnections => _open;
    public override bool Repeats => true;
    public override bool GivesEmptyPages => true;

    private GraphMailboxServer(WebApplication app) => _app = app;

    public static async Task<GraphMailboxServer> StartAsync()
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders();
        var server = new GraphMailboxServer(builder.Build());
        server._app.Run(server.HandleAsync);
        await server._app.StartAsync();
        return server;
    }

    public override IMailboxProviderReader CreateReader(
        MailboxTestAuthority authority
    ) => CreateReader(authority, authority);

    [SuppressMessage(
        "Reliability",
        "CA2000:Dispose objects before losing scope",
        Justification = "The handler wraps the shared one of the transports."
    )]
    public IMailboxProviderReader CreateReader(
        IMailConnectionAuthority authority,
        IMailAccessTokenSource tokens,
        GraphMailboxTimes? times = null
    )
    {
        var client = new GraphMailboxClient(
            Microsoft.Extensions.Options.Options.Create(
                new GraphMailboxReaderOptions
                {
                    ServiceRoot = Root,
                    AllowUnencryptedLoopback = true,
                    Handler = new CountingHandler(this),
                }
            )
        );
        _clients.Add(client);
        return new GraphMailboxReader(
            client,
            authority,
            tokens,
            TimeProvider.System
        )
        {
            Times = times ?? GraphMailboxTimes.Default,
        };
    }

    public override async ValueTask DisposeAsync()
    {
        _clients.ForEach(client => client.Dispose());
        await _app.StopAsync();
        await _app.DisposeAsync();
        await base.DisposeAsync();
    }

    /// <summary>A link as Graph writes it, under this server or another root.</summary>
    public string Link(
        string path,
        string kind,
        string token,
        Uri? root = null
    ) =>
        $"{root ?? Root}users/{Mailbox}/{path}?${kind}token={Uri.EscapeDataString(token)}";

    /// <summary>A folder inside another one.</summary>
    public string Nest(string name, string? parent)
    {
        string id = "AAMkFolder" + name + "=";
        _folders.Add((id, name, parent));
        _arrivals[id] = [];
        return id;
    }

    public GraphStored Add(string folderId, TestMail mail)
    {
        // Two messages in a row have ids that differ only by case.
        int pair = _created / 2;
        var message = new GraphStored(
            mail,
            folderId,
            _created++ % 2 == 0 ? $"AAMkItem{pair}=" : $"aamkITEM{pair}="
        );
        Messages.Add(message);
        _arrivals[folderId].Add(message);
        return message;
    }

    public static JsonObject Entry(GraphStored message) =>
        new()
        {
            ["id"] = message.Id,
            ["subject"] = "Subject",
            ["from"] = Recipient("Sender", "sender@example.test"),
            ["receivedDateTime"] = message.Mail.ReceivedAt.ToString(
                "yyyy-MM-ddTHH:mm:ssZ",
                CultureInfo.InvariantCulture
            ),
            ["hasAttachments"] = true,
            ["internetMessageId"] = $"<{message.Mail.MessageId}>",
        };

    public static JsonObject Recipient(string name, string address) =>
        new()
        {
            ["emailAddress"] = new JsonObject
            {
                ["name"] = name,
                ["address"] = address,
            },
        };

    public static JsonNode Describe(GraphFile file)
    {
        var description = new JsonObject
        {
            ["@odata.type"] = file.Type,
            ["id"] = file.Id,
            ["name"] = "file.txt",
            ["contentType"] = "text/plain",
            ["size"] = file.Size,
            ["isInline"] = false,
        };
        if (file.ItemType is not null)
        {
            description["item"] = new JsonObject
            {
                ["@odata.type"] = file.ItemType,
            };
        }
        return description;
    }

    protected override Task<string> AddFolderCoreAsync(string name) =>
        Task.FromResult(Nest(name, null));

    protected override Task DeliverCoreAsync(string folderId, TestMail mail)
    {
        Add(folderId, mail);
        return Task.CompletedTask;
    }

    protected override Task MoveCoreAsync(string messageId, string folderId)
    {
        GraphStored message = Find(messageId);
        message.FolderId = folderId;
        _arrivals[folderId].Add(message);
        return Task.CompletedTask;
    }

    protected override Task DeleteCoreAsync(string messageId)
    {
        Messages.Remove(Find(messageId));
        return Task.CompletedTask;
    }

    protected override Task LosePositionCoreAsync(string folderId)
    {
        _generation++;
        return Task.CompletedTask;
    }

    // Any request but a GET would change the mailbox.
    protected override Task<string> SnapshotAsync() =>
        Task.FromResult(
            string.Join(
                '\n',
                Messages
                    .Select(message =>
                        message.Id + message.FolderId + message.Mail
                    )
                    .Prepend($"changes {_changes}")
            )
        );

    private GraphStored Find(string messageId) =>
        Messages.Single(message => message.Mail.MessageId == messageId);

    private async Task HandleAsync(HttpContext context)
    {
        Interlocked.Increment(ref _requests);
        if (context.Request.Method != "GET")
        {
            _changes++;
        }
        string target = context
            .Features.GetRequiredFeature<IHttpRequestFeature>()
            .RawTarget;
        string[] parts = target.Split('?', 2);
        var call = new GraphReadCall(
            target,
            [.. parts[0].Split('/').Skip(1).Select(Uri.UnescapeDataString)],
            parts.Length == 1
                ? []
                : parts[1]
                    .Split('&')
                    .Select(part => part.Split('=', 2))
                    .ToDictionary(
                        pair => Uri.UnescapeDataString(pair[0]),
                        // A plus sign left as it is means a space.
                        pair =>
                            Uri.UnescapeDataString(pair[1].Replace('+', ' '))
                    ),
            context.Request.Headers["Prefer"].ToString(),
            context.Request.Headers.Authorization.ToString()
        );
        Calls.Enqueue(call);
        GraphReadReply reply = Override?.Invoke(call) ?? Answer(call);
        context.Response.StatusCode = reply.Status;
        context.Response.ContentType = "application/json";
        if (reply.Status == StatusCodes.Status429TooManyRequests)
        {
            context.Response.Headers.RetryAfter = "30";
        }
        if (reply.Location is not null)
        {
            context.Response.Headers.Location = reply.Location;
        }
        // Without a Content-Length, as Graph sends its bytes.
        await context.Response.StartAsync(context.RequestAborted);
        if (reply.Hang)
        {
            var gone = new TaskCompletionSource();
            await using CancellationTokenRegistration registration =
                context.RequestAborted.Register(gone.SetResult);
            await gone.Task;
            return;
        }
        await context.Response.WriteAsync(reply.Body, context.RequestAborted);
        if (reply.Abort)
        {
            await context.Response.Body.FlushAsync(context.RequestAborted);
            context.Abort();
        }
    }

    private GraphReadReply Answer(GraphReadCall call)
    {
        if (call.Authorization != "Bearer " + Token)
        {
            return GraphReadReply.Error(401, "InvalidAuthenticationToken");
        }
        // Without immutable ids no id of another call would be found.
        if (
            !call.Prefer.Contains(
                "IdType=\"ImmutableId\"",
                StringComparison.Ordinal
            )
        )
        {
            return GraphReadReply.Error(400, "ErrorInvalidIdMalformed");
        }
        return call.Path.Skip(1).ToArray() switch
        {
            ["users", Mailbox, "mailFolders", "delta"] => Folders(call),
            ["users", Mailbox, "mailFolders", var folder] => Folder(folder),
            [
                "users",
                Mailbox,
                "mailFolders",
                var folder,
                "messages",
                "delta",
            ] => Delta(call, folder),
            ["users", Mailbox, "mailFolders", _, "messages", var id] => Message(
                call,
                id
            ),
            ["users", Mailbox, "messages", var id] => Message(call, id),
            ["users", Mailbox, "messages", var id, "$value"] => With(
                id,
                message =>
                    new(
                        200,
                        $"Message-ID: <{message.Mail.MessageId}>\r\n\r\n{message.Mail.Text}\r\n"
                    )
            ),
            ["users", Mailbox, "messages", var id, "attachments"] => With(
                id,
                message =>
                    GraphReadReply.Ok(
                        new JsonObject
                        {
                            ["value"] = new JsonArray([
                                .. message.Files.Select(Describe),
                            ]),
                        }
                    )
            ),
            ["users", Mailbox, "messages", var id, "attachments", var file] =>
                WithFile(id, file, found => GraphReadReply.Ok(Describe(found))),
            [
                "users",
                Mailbox,
                "messages",
                var id,
                "attachments",
                var file,
                "$value",
            ] => WithFile(id, file, found => new(200, found.Content)),
            _ => GraphReadReply.Error(400, "BadRequest"),
        };
    }

    private GraphReadReply Folders(GraphReadCall call)
    {
        // Two at a time, so that a list of folders has pages.
        int done = call.Query.TryGetValue("$skiptoken", out string? token)
            ? int.Parse(token.Split('|')[1], CultureInfo.InvariantCulture)
            : 0;
        var page = new JsonObject
        {
            ["value"] = new JsonArray([
                .. _folders
                    .Skip(done)
                    .Take(2)
                    .Select(folder => new JsonObject
                    {
                        ["id"] = folder.Id,
                        ["displayName"] = folder.Name,
                        ["parentFolderId"] = folder.Parent ?? "AAMkRoot=",
                    }),
            ]),
        };
        bool more = done + 2 < _folders.Count;
        page[more ? "@odata.nextLink" : "@odata.deltaLink"] = Link(
            "mailFolders/delta",
            more ? "skip" : "delta",
            $"+/=%|{done + 2}"
        );
        return GraphReadReply.Ok(page);
    }

    private GraphReadReply Folder(string folder)
    {
        // A well-known name answers with the real id.
        (string? id, _, _) = _folders.Find(entry =>
            entry.Id == folder
            || folder.Equals(entry.Name, StringComparison.OrdinalIgnoreCase)
        );
        return id is null
            ? GraphReadReply.Error(404, "ErrorItemNotFound")
            : GraphReadReply.Ok(new JsonObject { ["id"] = id });
    }

    // The token holds the folder, the generation, the arrivals done and the
    // whole query of the first request.
    private GraphReadReply Delta(GraphReadCall call, string folder)
    {
        if (!_arrivals.TryGetValue(folder, out List<GraphStored>? arrivals))
        {
            return GraphReadReply.Error(404, "ErrorItemNotFound");
        }
        int size = int.Parse(
            call.Prefer.Split("odata.maxpagesize=")[1],
            CultureInfo.InvariantCulture
        );
        string? token = call.Query.GetValueOrDefault("$skiptoken")
            ?? call.Query.GetValueOrDefault("$deltatoken");
        string path = $"mailFolders/{folder}/messages/delta";
        if (token is null)
        {
            return
                call.Query.GetValueOrDefault("changeType") == "created"
                && call.Query.ContainsKey("$select")
                ? GraphReadReply.Ok(
                    new JsonObject
                    {
                        ["value"] = new JsonArray(),
                        ["@odata.nextLink"] = Link(
                            path,
                            "skip",
                            $"+/=%|{folder}|{_generation}|0"
                        ),
                    }
                )
                : GraphReadReply.Error(400, "BadRequest");
        }
        if (
            call.Query.Count != 1
            || token.Split('|')
                is not ["+/=%", var of, var generation, var from]
            || of != folder
            || generation != $"{_generation}"
        )
        {
            return GraphReadReply.Error(400, "BadRequest");
        }
        int done = int.Parse(from, CultureInfo.InvariantCulture);
        // One more than asked for, the last of the page before again, one
        // message twice and the newest first.
        GraphStored[] page =
        [
            .. arrivals
                .Skip(done)
                .Take(size + 1)
                .Concat(arrivals.Take(done).TakeLast(1))
                .Where(message =>
                    message.FolderId == folder && Messages.Contains(message)
                )
                .Reverse(),
        ];
        done = Math.Min(done + size + 1, arrivals.Count);
        bool more = done < arrivals.Count;
        JsonNode[] entries =
        [
            .. page.Concat(page.Take(1)).Select(Entry),
            // A removal and a change of the read flag.
            new JsonObject
            {
                ["@removed"] = new JsonObject { ["reason"] = "deleted" },
                ["id"] = "AAMkRemoved=",
            },
            new JsonObject { ["id"] = "AAMkChanged=" },
        ];
        return GraphReadReply.Ok(
            new JsonObject
            {
                ["value"] = new JsonArray(entries),
                [more ? "@odata.nextLink" : "@odata.deltaLink"] = Link(
                    path,
                    more ? "skip" : "delta",
                    $"+/=%|{folder}|{_generation}|{done}"
                ),
            }
        );
    }

    private GraphReadReply Message(GraphReadCall call, string id) =>
        With(id, message =>
        {
            string[] selected = call.Query["$select"].Split(',');
            var whole = new JsonObject
            {
                ["id"] = message.Id,
                ["parentFolderId"] = message.FolderId,
                ["toRecipients"] = new JsonArray(Recipient("Reader", Mailbox)),
                ["ccRecipients"] = new JsonArray(),
                ["replyTo"] = new JsonArray(),
                ["body"] = new JsonObject
                {
                    ["contentType"] = "text",
                    ["content"] = message.Mail.Text,
                },
                ["internetMessageHeaders"] = new JsonArray(
                    new JsonObject
                    {
                        ["name"] = "Message-ID",
                        ["value"] = $"<{message.Mail.MessageId}>",
                    }
                ),
            };
            foreach (string field in whole.Select(field => field.Key).ToArray())
            {
                if (field != "id" && !selected.Contains(field))
                {
                    whole.Remove(field);
                }
            }
            return GraphReadReply.Ok(whole);
        });

    private GraphReadReply With(
        string id,
        Func<GraphStored, GraphReadReply> answer
    ) =>
        Messages.Find(message => message.Id == id) is { } found
            ? answer(found)
            : GraphReadReply.Error(404, "ErrorItemNotFound");

    private GraphReadReply WithFile(
        string id,
        string file,
        Func<GraphFile, GraphReadReply> answer
    ) =>
        With(id, message =>
            message.Files.Find(found => found.Id == file) is { } found
                ? answer(found)
                : GraphReadReply.Error(404, "ErrorItemNotFound")
        );

    // Counts the responses whose content the reader has not disposed.
    private sealed class CountingHandler(GraphMailboxServer server)
        : DelegatingHandler(GraphSendMail.Handler)
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request,
            CancellationToken cancellationToken
        )
        {
            HttpResponseMessage response = await base.SendAsync(
                request,
                cancellationToken
            );
            Interlocked.Increment(ref server._open);
            response.Content = new CountedContent(response.Content, server);
            return response;
        }
    }

    private sealed class CountedContent(
        HttpContent inner,
        GraphMailboxServer server
    ) : HttpContent
    {
        private int _disposed;

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            inner.ReadAsStreamAsync();

        protected override Task<Stream> CreateContentReadStreamAsync(
            CancellationToken cancellationToken
        ) => inner.ReadAsStreamAsync(cancellationToken);

        protected override Task SerializeToStreamAsync(
            Stream stream,
            TransportContext? context
        ) => inner.CopyToAsync(stream);

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                Interlocked.Decrement(ref server._open);
                inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
