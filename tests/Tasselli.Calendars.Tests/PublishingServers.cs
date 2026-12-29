using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;

namespace Tasselli.Calendars.Tests;

internal sealed record PublishingCall(
    HttpMethod Method,
    Uri Address,
    string Authorization,
    string Prefer,
    JsonObject? Body
)
{
    public string Path => Address.AbsolutePath;

    public bool Creates(string collection) =>
        Method == HttpMethod.Post
        && Path.EndsWith("/" + collection, StringComparison.Ordinal);
}

/// <summary>
/// A provider that keeps calendars and answers as the real ones did on
/// 2026-12-29. It refuses to serve an address outside the calendars that were
/// created here.
/// </summary>
internal abstract class PublishingServer : HttpMessageHandler
{
    private readonly Lock _gate = new();

    // By id, each with its events by id. Someone else's calendar is not here.
    public Dictionary<string, PublishedCalendar> Calendars { get; } = [];

    public ConcurrentQueue<PublishingCall> Calls { get; } = new();

    /// <summary>Answers in place of the server, when it gives something.</summary>
    public Func<
        PublishingCall,
        Task<HttpResponseMessage?>
    >? Before { get; set; }

    /// <summary>Runs after the server did its work, before it answers.</summary>
    public Func<PublishingCall, Task>? After { get; set; }

    public PublishedCalendar Only => Assert.Single(Calendars).Value;

    protected int Made { get; set; }

    /// <summary>What the person does in the web page of the provider.</summary>
    public void DeleteCalendars()
    {
        lock (_gate)
        {
            Calendars.Clear();
        }
    }

    /// <summary>What the next call that matches gets, once.</summary>
    public void RefuseOnce(
        Func<PublishingCall, bool> match,
        Func<HttpResponseMessage> answer
    )
    {
        int left = 1;
        Before = call =>
            Task.FromResult(
                match(call) && Interlocked.Decrement(ref left) >= 0
                    ? answer()
                    : null
            );
    }

    /// <summary>Holds the answers to the calls that match until all of them are here.</summary>
    public void Gather(int count, Func<PublishingCall, bool> match)
    {
        int waiting = 0;
        var all = new TaskCompletionSource(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        After = async call =>
        {
            if (match(call))
            {
                if (Interlocked.Increment(ref waiting) == count)
                {
                    all.SetResult();
                }
                await all.Task.WaitAsync(TimeSpan.FromSeconds(30));
            }
        };
    }

    public static HttpResponseMessage Json(
        HttpStatusCode status,
        JsonNode body
    ) =>
        new(status)
        {
            Content = new StringContent(
                body.ToJsonString(),
                Encoding.UTF8,
                "application/json"
            ),
        };

    public static HttpResponseMessage Throttled()
    {
        var answer = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
        answer.Headers.RetryAfter = new RetryConditionHeaderValue(
            TimeSpan.FromSeconds(17)
        );
        return answer;
    }

    protected abstract HttpResponseMessage Answer(PublishingCall call);

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var call = new PublishingCall(
            request.Method,
            request.RequestUri!,
            request.Headers.Authorization!.ToString(),
            request.Headers.TryGetValues(
                "Prefer",
                out IEnumerable<string>? values
            )
                ? string.Join(',', values)
                : string.Empty,
            request.Content is null
                ? null
                : JsonNode
                    .Parse(
                        await request.Content.ReadAsStringAsync(
                            cancellationToken
                        )
                    )!
                    .AsObject()
        );
        Calls.Enqueue(call);
        if (
            Before is { } before
            && await before(call).WaitAsync(cancellationToken) is { } instead
        )
        {
            return instead;
        }
        HttpResponseMessage answer;
        lock (_gate)
        {
            answer = Answer(call);
        }
        if (After is { } after)
        {
            await after(call);
        }
        return answer;
    }
}

internal sealed record PublishedCalendar(string Name)
{
    public Dictionary<string, JsonObject> Events { get; } = [];

    public IEnumerable<JsonObject> Shown =>
        Events.Values.Where(item => (string?)item["status"] != "cancelled");
}

internal sealed class GooglePublishingServer : PublishingServer
{
    private const string Root = "/calendar/v3/calendars";

    // Google goes on taking writes for a moment after a deletion.
    public int TakesAfterDeletion { get; set; }

    public static HttpResponseMessage Error(
        HttpStatusCode status,
        string reason
    ) =>
        Json(
            status,
            new JsonObject
            {
                ["error"] = new JsonObject
                {
                    ["code"] = (int)status,
                    ["message"] = "ANSWER-CANARY",
                    ["errors"] = new JsonArray(
                        new JsonObject { ["reason"] = reason }
                    ),
                },
            }
        );

    protected override HttpResponseMessage Answer(PublishingCall call)
    {
        Assert.Equal("www.googleapis.com", call.Address.Host);
        Assert.StartsWith(Root, call.Path, StringComparison.Ordinal);
        string[] path = call.Path[Root.Length..]
            .Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (path.Length == 0)
        {
            Assert.Equal(HttpMethod.Post, call.Method);
            string made = $"c_{++Made}@group.calendar.google.com";
            Calendars[made] = new((string)call.Body!["summary"]!);
            return Json(HttpStatusCode.OK, new JsonObject { ["id"] = made });
        }
        bool isWrite = path.Length > 1 && call.Method != HttpMethod.Get;
        if (isWrite)
        {
            Assert.Contains(
                "sendUpdates=none",
                call.Address.Query,
                StringComparison.Ordinal
            );
        }
        if (
            !Calendars.TryGetValue(
                Uri.UnescapeDataString(path[0]),
                out PublishedCalendar? calendar
            )
        )
        {
            return isWrite && TakesAfterDeletion-- > 0
                ? Json(HttpStatusCode.OK, new JsonObject { ["id"] = "late" })
                : Error(HttpStatusCode.NotFound, "notFound");
        }
        if (path.Length == 1)
        {
            Assert.Equal(HttpMethod.Delete, call.Method);
            Calendars.Remove(Uri.UnescapeDataString(path[0]));
            return new(HttpStatusCode.NoContent);
        }
        Assert.Equal("events", path[1]);
        return path.Length == 2
            ? Collection(call, calendar)
            : Event(call, calendar, Assert.Single(path[2..]));
    }

    private static HttpResponseMessage Collection(
        PublishingCall call,
        PublishedCalendar calendar
    )
    {
        if (call.Method == HttpMethod.Get)
        {
            return Json(
                HttpStatusCode.OK,
                new JsonObject { ["kind"] = "calendar#events" }
            );
        }
        Assert.Equal(HttpMethod.Post, call.Method);
        string id = (string)call.Body!["id"]!;
        Assert.Matches("^[a-v0-9]{5,1024}$", id);
        return calendar.Events.TryAdd(id, call.Body)
            ? Json(HttpStatusCode.OK, new JsonObject { ["id"] = id })
            // Also for an event that was removed.
            : Error(HttpStatusCode.Conflict, "duplicate");
    }

    private static HttpResponseMessage Event(
        PublishingCall call,
        PublishedCalendar calendar,
        string id
    )
    {
        if (!calendar.Events.TryGetValue(id, out JsonObject? known))
        {
            return Error(HttpStatusCode.NotFound, "notFound");
        }
        if (call.Method == HttpMethod.Put)
        {
            calendar.Events[id] = call.Body!;
            return Json(HttpStatusCode.OK, new JsonObject { ["id"] = id });
        }
        Assert.Equal(HttpMethod.Delete, call.Method);
        if ((string?)known["status"] == "cancelled")
        {
            return Error(HttpStatusCode.Gone, "deleted");
        }
        known["status"] = "cancelled";
        return new(HttpStatusCode.NoContent);
    }
}

internal sealed class GraphPublishingServer : PublishingServer
{
    private const string Root = "/v1.0/me/calendars";
    private const string Property =
        "String {7a0f7c0e-5b1e-4d53-9d0c-3f6f0a6b8e21} Name tasselli-key";

    // Each event as it was created: Graph compares a repeated id with it.
    private readonly Dictionary<string, string> _sent = [];

    // The filter answers an empty page first, with a link to the next.
    public bool PagesEmpty { get; set; }

    /// <summary>
    /// Takes a repeated transaction id, as Graph was seen to do for events that
    /// are created at the same time.
    /// </summary>
    public bool TakesRepeatedIds { get; set; }

    /// <summary>The key of an event, which only its property has.</summary>
    public static string Key(JsonObject item) =>
        (string)item["singleValueExtendedProperties"]![0]!["value"]!;

    /// <summary>Another event with the same key, as a copy by the person.</summary>
    public string Copy(string id)
    {
        string copy = "AAMkCopy" + ++Made + "=";
        Only.Events[copy] = Only.Events[id].DeepClone().AsObject();
        Only.Events[copy].Remove("transactionId");
        return copy;
    }

    /// <summary>A person moves the only event to a calendar of their own.</summary>
    public PublishedCalendar Move()
    {
        (string id, JsonObject item) = Assert.Single(Only.Events);
        Only.Events.Remove(id);
        string moved = "AAMkMoved" + ++Made + "=";
        _sent[moved] = _sent[id];
        var other = new PublishedCalendar("Theirs");
        other.Events[moved] = item;
        Calendars["AAMkTheirs="] = other;
        return other;
    }

    public static HttpResponseMessage Error(
        HttpStatusCode status,
        string code
    ) =>
        Json(
            status,
            new JsonObject
            {
                ["error"] = new JsonObject
                {
                    ["code"] = code,
                    ["message"] = "ANSWER-CANARY",
                },
            }
        );

    protected override HttpResponseMessage Answer(PublishingCall call)
    {
        Assert.Equal("graph.microsoft.com", call.Address.Host);
        Assert.StartsWith(Root, call.Path, StringComparison.Ordinal);
        string[] path =
        [
            .. call.Path[Root.Length..]
                .Split('/', StringSplitOptions.RemoveEmptyEntries)
                .Select(Uri.UnescapeDataString),
        ];
        if (path.Length == 0)
        {
            Assert.Equal(HttpMethod.Post, call.Method);
            string name = (string)call.Body!["name"]!;
            if (Calendars.Values.Any(known => known.Name == name))
            {
                return Error(HttpStatusCode.Conflict, "ErrorFolderExists");
            }
            string made = $"AAMkCalendar{++Made}=";
            Calendars[made] = new(name);
            return Json(
                HttpStatusCode.Created,
                new JsonObject { ["id"] = made }
            );
        }
        if (!path[0].StartsWith("AAMk", StringComparison.Ordinal))
        {
            return Error(HttpStatusCode.BadRequest, "ErrorInvalidIdMalformed");
        }
        if (!Calendars.TryGetValue(path[0], out PublishedCalendar? calendar))
        {
            return Error(HttpStatusCode.NotFound, "ErrorItemNotFound");
        }
        if (path.Length == 1)
        {
            Assert.Equal(HttpMethod.Delete, call.Method);
            Calendars.Remove(path[0]);
            return new(HttpStatusCode.NoContent);
        }
        Assert.Equal("events", path[1]);
        // With an immutable id, a write would follow an event that a person moved.
        Assert.Empty(call.Prefer);
        return path.Length == 2
            ? Collection(call, calendar)
            : Event(call, Assert.Single(path[2..]));
    }

    private HttpResponseMessage Collection(
        PublishingCall call,
        PublishedCalendar calendar
    )
    {
        if (call.Method == HttpMethod.Get)
        {
            return Find(call, calendar);
        }
        Assert.Equal(HttpMethod.Post, call.Method);
        string? transaction = (string?)call.Body!["transactionId"];
        Assert.True(transaction is null || Guid.TryParse(transaction, out _));
        Assert.Equal(
            Property,
            (string?)call.Body["singleValueExtendedProperties"]![0]!["id"]
        );
        foreach (PublishedCalendar other in Calendars.Values)
        {
            foreach ((string id, JsonObject known) in other.Events)
            {
                if (
                    TakesRepeatedIds
                    || transaction is null
                    || (string?)known["transactionId"] != transaction
                )
                {
                    continue;
                }
                if (_sent[id] != call.Body.ToJsonString())
                {
                    return Error(
                        HttpStatusCode.BadRequest,
                        "ErrorDuplicateTransactionId"
                    );
                }
                if (ReferenceEquals(other, calendar))
                {
                    // The event as it is now.
                    return Json(
                        HttpStatusCode.Created,
                        new JsonObject { ["id"] = id }
                    );
                }
            }
        }
        string made = "AAMkEvent/" + ++Made + "+=";
        _sent[made] = call.Body.ToJsonString();
        calendar.Events[made] = call.Body;
        return Json(HttpStatusCode.Created, new JsonObject { ["id"] = made });
    }

    private HttpResponseMessage Find(
        PublishingCall call,
        PublishedCalendar calendar
    )
    {
        string query = Uri.UnescapeDataString(call.Address.Query);
        const string start =
            "$filter=singleValueExtendedProperties/Any(ep: ep/id eq '"
            + Property
            + "' and ep/value eq '";
        int at = query.IndexOf(start, StringComparison.Ordinal);
        if (at < 0)
        {
            Assert.Equal("?$select=id&$top=1", query);
            return Json(
                HttpStatusCode.OK,
                new JsonObject { ["value"] = new JsonArray() }
            );
        }
        if (PagesEmpty && !query.Contains("$skip=1", StringComparison.Ordinal))
        {
            return Json(
                HttpStatusCode.OK,
                new JsonObject
                {
                    ["value"] = new JsonArray(),
                    ["@odata.nextLink"] = call.Address.AbsoluteUri + "&$skip=1",
                }
            );
        }
        string key = query[(at + start.Length)..].Split('\'')[0];
        return Json(
            HttpStatusCode.OK,
            new JsonObject
            {
                ["value"] = new JsonArray([
                    .. calendar
                        .Events.Where(item =>
                            Key(item.Value)
                                .Equals(key, StringComparison.OrdinalIgnoreCase)
                        )
                        .Select(item => new JsonObject { ["id"] = item.Key }),
                ]),
            }
        );
    }

    // Graph takes the id of an event of any calendar here.
    private HttpResponseMessage Event(PublishingCall call, string id)
    {
        PublishedCalendar? calendar = Calendars.Values.FirstOrDefault(known =>
            known.Events.ContainsKey(id)
        );
        if (
            calendar is null
            || !calendar.Events.TryGetValue(id, out JsonObject? known)
        )
        {
            return Error(HttpStatusCode.BadRequest, "ErrorInvalidRequest");
        }
        if (call.Method == HttpMethod.Delete)
        {
            calendar.Events.Remove(id);
            return new(HttpStatusCode.NoContent);
        }
        Assert.Equal(HttpMethod.Patch, call.Method);
        foreach ((string name, JsonNode? value) in call.Body!)
        {
            known[name] = value?.DeepClone();
        }
        return Json(HttpStatusCode.OK, new JsonObject { ["id"] = id });
    }
}
