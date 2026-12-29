using System.Collections.Immutable;
using System.Net;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Tests;

public sealed class GoogleCalendarTests : IDisposable
{
    private const string Holidays =
        "it.italian#holiday@group.v.calendar.google.com";

    private readonly Host _host = new(CalendarProvider.Google);

    public void Dispose() => _host.Dispose();

    [Fact]
    public async Task OnlyCalendarsThatShowTheirEventsAreListed()
    {
        static JsonObject Entry(string id, string? role) =>
            new()
            {
                ["id"] = id,
                ["accessRole"] = role,
                ["summary"] = "Summary",
            };
        JsonObject own = Entry("own", "owner");
        own["primary"] = true;
        own["summaryOverride"] = "Mine";
        JsonObject deleted = Entry("deleted", "owner");
        deleted["deleted"] = true;
        _host.Server.Answer = call =>
            call.Address.Query.Contains("pageToken", StringComparison.Ordinal)
                ? Page("calendarList", null, Entry("read", "reader"))
                : Page(
                    "calendarList",
                    "second",
                    own,
                    deleted,
                    Entry("busy", "freeBusyReader"),
                    Entry("unknown", null)
                );

        ImmutableArray<CalendarInfo> calendars =
            await _host.Reader.ListCalendarsAsync(Sample.Connection, null);

        Assert.Equal(
            [
                new CalendarInfo("own", "Mine", true, true),
                new CalendarInfo("read", "Summary", false, false),
            ],
            calendars.OrderBy(item => item.Id, StringComparer.Ordinal)
        );
        Assert.StartsWith(
            "https://www.googleapis.com/calendar/v3/users/me/calendarList?maxResults=250&fields=",
            _host.Server.Calls.First().Address.AbsoluteUri,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task TheQueryAsksForTheOccurrencesAndTheEscapedCalendar()
    {
        _host.Server.Answer = _ => Page("events", null);

        await _host.Reader.ReadAsync(
            Sample.Request(Holidays) with
            {
                From = Sample.From.AddMilliseconds(500),
                To = Sample.To.AddMilliseconds(500),
            }
        );

        string address = Assert.Single(_host.Server.Calls).Address.AbsoluteUri;
        Assert.StartsWith(
            "https://www.googleapis.com/calendar/v3/calendars/it.italian%23holiday%40group.v.calendar.google.com/events?",
            address,
            StringComparison.Ordinal
        );
        Assert.Contains(
            "singleEvents=true&timeMin=2027-02-28T10%3A00%3A00Z&timeMax=2027-03-31T12%3A00%3A01Z&maxResults=500&maxAttendees=1&eventTypes=default&eventTypes=focusTime&eventTypes=fromGmail&eventTypes=outOfOffice&fields=",
            address,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task EventsAreRead()
    {
        JsonObject occurrence = Event("series_1");
        occurrence["recurringEventId"] = "series";
        occurrence["summary"] = "Title";
        occurrence["location"] = "Room";
        occurrence["visibility"] = "confidential";
        occurrence["status"] = "tentative";
        occurrence["attendees"] = new JsonArray(
            new JsonObject { ["self"] = true, ["responseStatus"] = "declined" }
        );
        JsonObject other = Event("series_2");
        other["recurringEventId"] = "series";
        other["transparency"] = "transparent";
        other["attendees"] = new JsonArray(
            new JsonObject { ["responseStatus"] = "declined" }
        );
        JsonObject day = Event("day");
        day["start"] = new JsonObject { ["date"] = "2027-03-02" };
        day["end"] = new JsonObject { ["date"] = "2027-03-03" };
        day["eventType"] = "outOfOffice";
        _host.Server.Answer = _ => Page("events", null, occurrence, other, day);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.True(window.IsComplete);
        var events = window.Events.ToDictionary(item => item.Id);
        CalendarEvent first = events["series_1"];
        Assert.Equal("series", first.SeriesId);
        Assert.Equal("series", events["series_2"].SeriesId);
        Assert.Equal("\"1\"", first.Version);
        Assert.Equal("Title", first.Title);
        Assert.Equal("Room", first.Location);
        Assert.Equal(CalendarAvailability.Tentative, first.Availability);
        Assert.True(first.IsPrivate);
        Assert.True(first.IsDeclined);
        Assert.Equal(
            new DateTimeOffset(2027, 3, 2, 8, 0, 0, TimeSpan.Zero),
            first.Start.Instant
        );
        Assert.Equal(
            CalendarAvailability.Free,
            events["series_2"].Availability
        );
        Assert.False(events["series_2"].IsDeclined);
        Assert.True(events["day"].Start.IsDate);
        Assert.Equal(new DateOnly(2027, 3, 3), events["day"].End.Date);
        Assert.Equal(
            CalendarAvailability.OutOfOffice,
            events["day"].Availability
        );
    }

    [Theory]
    [InlineData("{\"dateTime\":\"2027-03-02T09:00:00\"}")]
    [InlineData("{\"dateTime\":\"2027-03-02T09:00:00.5\"}")]
    [InlineData(
        "{\"date\":\"2027-03-02\",\"dateTime\":\"2027-03-02T09:00:00Z\"}"
    )]
    [InlineData("{\"date\":\"02/03/2027\"}")]
    [InlineData("{}")]
    [InlineData("7")]
    public async Task ATimeThatCannotBeUnderstoodIsCounted(string start)
    {
        JsonObject broken = Event("broken");
        broken["start"] = JsonNode.Parse(start);
        _host.Server.Answer = _ => Page("events", null, broken);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Empty(window.Events);
        Assert.Equal(1, window.Unreadable);
        Assert.False(window.IsComplete);
    }

    [Fact]
    public async Task AnEmptyPageWithATokenGoesOnAndACancelledEventIsRemoved()
    {
        _host.Server.Answer = call =>
            call.Address.Query switch
            {
                var query
                    when query.EndsWith(
                        "pageToken=c%2B",
                        StringComparison.Ordinal
                    ) => Page(
                    "events",
                    null,
                    new JsonObject { ["id"] = "one", ["status"] = "cancelled" },
                    Event("two")
                ),
                var query
                    when query.EndsWith(
                        "pageToken=b",
                        StringComparison.Ordinal
                    ) => StubHandler.Text(
                    "{\"kind\":\"calendar#events\",\"nextPageToken\":\"c+\"}"
                ),
                _ => Page("events", "b", Event("one")),
            };

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Equal("two", Assert.Single(window.Events).Id);
        Assert.True(window.IsComplete);
        Assert.Equal(3, _host.Server.Calls.Count);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"kind\":\"calendar#other\"}")]
    [InlineData("{\"kind\":\"calendar#events\",\"items\":{}}")]
    [InlineData("{\"kind\":\"calendar#events\",\"nextPageToken\":null}")]
    [InlineData("{\"kind\":\"calendar#events\",\"nextPageToken\":\"\"}")]
    [InlineData("{\"kind\":\"calendar#events\",\"nextPageToken\":7}")]
    public async Task APageThatDoesNotSayHowTheListGoesOnIsRejected(string body)
    {
        _host.Server.Answer = _ => StubHandler.Text(body);

        await FailsAsync(CalendarFailure.Rejected);
    }

    [Fact]
    public async Task ATokenSeenBeforeIsRefused()
    {
        _host.Server.Answer = _ => Page("events", "again");

        await FailsAsync(CalendarFailure.Rejected);

        Assert.Equal(2, _host.Server.Calls.Count);
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    public async Task APointSegmentIsNotAskedFor(string id)
    {
        await FailsAsync(CalendarFailure.CalendarNotFound, id);

        Assert.Empty(_host.Server.Calls);
    }

    [Theory]
    [InlineData("rateLimitExceeded", CalendarFailure.Throttled)]
    [InlineData("userRateLimitExceeded", CalendarFailure.Throttled)]
    [InlineData("quotaExceeded", CalendarFailure.Throttled)]
    [InlineData(
        "insufficientPermissions",
        CalendarFailure.AuthenticationRequired
    )]
    [InlineData("forbidden", CalendarFailure.AccessDenied)]
    public async Task TheReasonOfARefusalCounts(
        string reason,
        CalendarFailure failure
    )
    {
        _host.Server.Answer = _ =>
            StubHandler.Json(
                new JsonObject
                {
                    ["error"] = new JsonObject
                    {
                        ["errors"] = new JsonArray(
                            new JsonObject { ["reason"] = reason }
                        ),
                    },
                },
                HttpStatusCode.Forbidden
            );

        await FailsAsync(failure);

        // Only a 401 is worth a new token.
        Assert.Single(_host.Server.Calls);
        Assert.Empty(_host.Tokens.Invalidated);
    }

    private async Task FailsAsync(
        CalendarFailure failure,
        string calendar = Holidays
    )
    {
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                _host.Reader.ReadAsync(Sample.Request(calendar))
        );
        Assert.Equal(failure, error.Failure);
    }

    private static HttpResponseMessage Page(
        string kind,
        string? next,
        params JsonObject[] items
    )
    {
        var page = new JsonObject
        {
            ["kind"] = "calendar#" + kind,
            ["items"] = new JsonArray([
                .. items.Select(item => item.DeepClone()),
            ]),
        };
        if (next is not null)
        {
            page["nextPageToken"] = next;
        }
        return StubHandler.Json(page);
    }

    private static JsonObject Event(string id) =>
        new()
        {
            ["id"] = id,
            ["etag"] = "\"1\"",
            ["start"] = new JsonObject
            {
                ["dateTime"] = "2027-03-02T09:00:00+01:00",
            },
            ["end"] = new JsonObject
            {
                ["dateTime"] = "2027-03-02T10:00:00+01:00",
            },
        };
}
