using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Calendars;
using Tasselli.Calendars.Google;
using Tasselli.Calendars.MicrosoftGraph;

namespace Tasselli.Calendars.Tests;

internal static class Sample
{
    public const string Connection = "connection";
    public const string Calendar = "AAMkCalendar=";
    public static readonly DateTimeOffset From = new(
        2027,
        3,
        1,
        0,
        0,
        0,
        TimeSpan.Zero
    );
    public static readonly DateTimeOffset To = From.AddDays(30);

    public static CalendarReadRequest Request(string calendar = Calendar) =>
        new(Connection, null, calendar, From, To);

    public static CalendarEvent Event(
        string id,
        CalendarTime? start = null,
        CalendarTime? end = null
    ) =>
        new(
            id,
            "v1",
            start ?? CalendarTime.At(From.AddDays(1)),
            end ?? CalendarTime.At(From.AddDays(1).AddHours(1))
        );
}

internal sealed class FakeAuthority : ICalendarConnectionAuthority
{
    public CalendarProvider Provider { get; set; }

    public CalendarCapability Capabilities { get; set; } =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    public ImmutableArray<string> Readable { get; set; } =
    [CalendarConnection.EveryCalendar];

    public Func<CalendarConnection?, CalendarConnection?> Answer { get; set; } =
        connection => connection;

    public Exception? Failure { get; set; }

    public Task<CalendarConnection?> ResolveAsync(
        string connectionId,
        short? databaseIndex,
        CalendarCapability capability,
        CancellationToken cancellationToken
    ) =>
        Failure is null
            ? Task.FromResult(
                Answer(
                    new(connectionId, 7, Provider, Capabilities)
                    {
                        DatabaseIndex = databaseIndex,
                        ReadableCalendars = Readable,
                    }
                )
            )
            : Task.FromException<CalendarConnection?>(Failure);
}

internal sealed class FakeTokens : ICalendarTokenSource
{
    public int Asked { get; private set; }

    public List<string> Invalidated { get; } = [];

    public CalendarCapability Covers { get; set; } =
        CalendarCapability.Read | CalendarCapability.ListCalendars;

    public Func<
        CalendarConnection,
        int,
        CalendarAccessToken
    >? Make { get; set; }

    public Task<CalendarAccessToken> GetAsync(
        CalendarConnection connection,
        CancellationToken cancellationToken
    )
    {
        Asked++;
        return Task.FromResult(
            Make?.Invoke(connection, Asked)
                ?? new CalendarAccessToken(
                    "token-canary-" + Asked,
                    connection.Id,
                    connection.DatabaseIndex,
                    connection.Revision,
                    connection.Provider,
                    Covers
                )
        );
    }

    public void Invalidate(CalendarAccessToken token) =>
        Invalidated.Add(token.Reveal());
}

internal sealed record Call(Uri Address, string Authorization, string Prefer);

internal sealed class StubHandler : HttpMessageHandler
{
    public ConcurrentQueue<Call> Calls { get; } = new();

    public Func<Call, HttpResponseMessage> Answer { get; set; } =
        _ => Json(new JsonObject());

    public static HttpResponseMessage Json(
        JsonNode body,
        HttpStatusCode status = HttpStatusCode.OK
    ) => Text(body.ToJsonString(), status);

    public static HttpResponseMessage Text(
        string body,
        HttpStatusCode status = HttpStatusCode.OK
    ) =>
        new(status)
        {
            Content = new StringContent(
                body,
                Encoding.UTF8,
                "application/json"
            ),
        };

    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken
    )
    {
        Assert.Equal(HttpMethod.Get, request.Method);
        var call = new Call(
            request.RequestUri!,
            request.Headers.Authorization!.ToString(),
            request.Headers.TryGetValues(
                "Prefer",
                out IEnumerable<string>? values
            )
                ? string.Join(',', values)
                : string.Empty
        );
        Calls.Enqueue(call);
        return Task.FromResult(Answer(call));
    }
}

/// <summary>The registered reader of one provider over a stub of its server.</summary>
internal sealed class Host : IDisposable
{
    private readonly ServiceProvider _services;
    private readonly CalendarHttp _http;

    public FakeAuthority Authority { get; } = new();

    public FakeTokens Tokens { get; } = new();

    public StubHandler Server { get; } = new();

    public ICalendarReader Reader { get; }

    public Host(CalendarProvider provider)
    {
        Authority.Provider = provider;
        _http = new CalendarHttp(Server, TimeProvider.System);
        var services = new ServiceCollection();
        services.AddTasselliGraphCalendars().AddTasselliGoogleCalendars();
        services.AddSingleton(_http);
        services.AddSingleton<ICalendarConnectionAuthority>(Authority);
        services.AddSingleton<ICalendarTokenSource>(Tokens);
        _services = services.BuildServiceProvider(validateScopes: true);
        Reader = _services.GetRequiredService<ICalendarReader>();
    }

    public void Dispose()
    {
        _services.Dispose();
        _http.Dispose();
        Server.Dispose();
    }
}
