using System.Collections.Immutable;
using System.Globalization;
using System.Net;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;
using Tasselli.Calendars.MicrosoftGraph;
using Tasselli.Testing;

namespace Tasselli.Calendars.Tests;

public sealed class GraphCalendarTests : IDisposable
{
    private const string View =
        "https://graph.microsoft.com/v1.0/me/calendars/AAMkCalendar%3D/calendarView";

    private readonly Host _host = new(CalendarProvider.MicrosoftGraph);

    public void Dispose() => _host.Dispose();

    [Fact]
    public async Task CalendarsAreListed()
    {
        _host.Server.Answer = _ =>
            Page(
                null,
                new JsonObject
                {
                    ["id"] = "AAMkOne=",
                    ["name"] = "One",
                    ["canEdit"] = true,
                    ["isDefaultCalendar"] = true,
                }
            );

        ImmutableArray<CalendarInfo> calendars =
            await _host.Reader.ListCalendarsAsync(Sample.Connection, null);

        Assert.Equal(
            new CalendarInfo("AAMkOne=", "One", true, true),
            Assert.Single(calendars)
        );
        Call call = Assert.Single(_host.Server.Calls);
        Assert.Equal(
            "https://graph.microsoft.com/v1.0/me/calendars?$select=id,name,canEdit,isDefaultCalendar&$top=100",
            call.Address.AbsoluteUri
        );
        Assert.Equal("Bearer token-canary-1", call.Authorization);
        Assert.Empty(call.Prefer);
    }

    [Fact]
    public async Task ASeriesGivesItsOccurrencesWithTheirOwnIds()
    {
        JsonObject first = Event("AAMkFirst=");
        first["seriesMasterId"] = "AAMkSeries=";
        first["showAs"] = "oof";
        first["sensitivity"] = "confidential";
        first["subject"] = "Title";
        first["location"] = new JsonObject { ["displayName"] = "Room" };
        first["responseStatus"] = new JsonObject { ["response"] = "declined" };
        JsonObject second = Event("AAMkSecond=");
        second["seriesMasterId"] = "AAMkSeries=";
        _host.Server.Answer = _ => Page(null, first, second);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.True(window.IsComplete);
        Assert.Equal(
            2,
            window.Events.Select(item => item.Id).Distinct().Count()
        );
        Assert.All(window.Events, item =>
            Assert.Equal("AAMkSeries=", item.SeriesId)
        );
        CalendarEvent read = window.Events.Single(item =>
            item.Id == "AAMkFirst="
        );
        Assert.Equal("Title", read.Title);
        Assert.Equal("Room", read.Location);
        Assert.Equal(CalendarAvailability.OutOfOffice, read.Availability);
        Assert.True(read.IsPrivate);
        Assert.True(read.IsDeclined);
        Assert.Equal(
            new DateTimeOffset(2027, 3, 2, 9, 0, 0, TimeSpan.Zero),
            read.Start.Instant
        );
        Call call = Assert.Single(_host.Server.Calls);
        Assert.StartsWith(
            View
                + "?startDateTime=2027-02-28T10:00:00Z&endDateTime=2027-03-31T12:00:00Z&$select=id,",
            call.Address.AbsoluteUri,
            StringComparison.Ordinal
        );
        Assert.Equal("IdType=\"ImmutableId\"", call.Prefer);
    }

    [Theory]
    [InlineData(
        "2027-03-02T00:00:00.0000000",
        "UTC",
        "Europe/Rome",
        "2027-03-02"
    )]
    [InlineData(
        "2027-03-01T23:00:00.0000000",
        "UTC",
        "Europe/Rome",
        "2027-03-02"
    )]
    [InlineData(
        "2027-03-01T23:00:00.0000000",
        "UTC",
        "W. Europe Standard Time",
        "2027-03-02"
    )]
    [InlineData("2027-03-01T22:00:00.0000000", "UTC", "Europe/Rome", null)]
    [InlineData("2027-03-01T23:00:00.0000000", "UTC", "No/Zone", null)]
    [InlineData(
        "2027-03-01T23:00:00.0000000",
        "Europe/Rome",
        "Europe/Rome",
        null
    )]
    [InlineData("2027-03-01T23:00:00.0000000", "UTC", "/etc/hosts", null)]
    [InlineData("2027-03-01T23:00:00.0000000", "UTC", "../zoneinfo/UTC", null)]
    [InlineData(
        "2027-03-01T23:00:00.0000000",
        "UTC",
        "Europe/../Europe/Rome",
        null
    )]
    public async Task AWholeDayIsADateAndNeverAMoment(
        string start,
        string zone,
        string original,
        string? day
    )
    {
        JsonObject whole = Event("AAMkDay=");
        whole["isAllDay"] = true;
        whole["originalStartTimeZone"] = original;
        whole["start"] = Time(start, zone);
        whole["end"] = Time(
            start
                .Replace("-01T", "-02T", StringComparison.Ordinal)
                .Replace("-02T00", "-03T00", StringComparison.Ordinal),
            zone
        );
        _host.Server.Answer = _ => Page(null, whole);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        if (day is null)
        {
            Assert.Empty(window.Events);
            Assert.Equal(1, window.Unreadable);
            Assert.False(window.IsComplete);
        }
        else
        {
            CalendarTime read = Assert.Single(window.Events).Start;
            Assert.True(read.IsDate);
            Assert.Equal(day, read.Date.ToString("yyyy-MM-dd", null));
        }
    }

    [Theory]
    [InlineData("changeKey", null)]
    [InlineData("isAllDay", null)]
    [InlineData("start", null)]
    [InlineData("subject", "7")]
    [InlineData("sensitivity", "7")]
    [InlineData(
        "start",
        "{\"dateTime\":\"2027-03-02T09:00:00\",\"timeZone\":\"Europe/Rome\"}"
    )]
    [InlineData(
        "start",
        "{\"dateTime\":\"2027-03-02T09:00:00Z\",\"timeZone\":\"UTC\"}"
    )]
    public async Task AnEventThatCannotBeUnderstoodIsCounted(
        string name,
        string? value
    )
    {
        JsonObject broken = Event("AAMkBroken=");
        broken[name] = value is null ? null : JsonNode.Parse(value);
        _host.Server.Answer = _ => Page(null, broken, Event("AAMkGood="));

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Equal("AAMkGood=", Assert.Single(window.Events).Id);
        Assert.Equal(1, window.Unreadable);
        Assert.False(window.IsComplete);
    }

    [Fact]
    public async Task ACancelledEventCountsAsRemovedAlsoWhenAPageHadIt()
    {
        var cancelled = new JsonObject
        {
            ["id"] = "AAMkOne=",
            ["isCancelled"] = true,
        };
        _host.Server.Answer = call =>
            call.Address.Query.Contains("skip", StringComparison.Ordinal)
                ? Page(null, cancelled)
                : Page(View + "?$skip=1", Event("AAMkOne="));

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Empty(window.Events);
        Assert.Equal(0, window.Unreadable);
        Assert.True(window.IsComplete);
    }

    [Fact]
    public async Task AnEmptyPageWithANextLinkGoesOn()
    {
        _host.Server.Answer = call =>
            call.Address.Query.Contains("skip", StringComparison.Ordinal)
                ? Page(null, Event("AAMkOne="))
                // Graph can write the same segment in another way.
                : Page(
                    "https://graph.microsoft.com/v1.0/me/calendars/AAMkCalendar=/calendarView?$skip=10"
                );

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Single(window.Events);
        Assert.True(window.IsComplete);
        Assert.Equal(
            View + "?$skip=10",
            _host.Server.Calls.Last().Address.AbsoluteUri
        );
        Assert.All(_host.Server.Calls, call =>
            Assert.Equal("IdType=\"ImmutableId\"", call.Prefer)
        );
    }

    [Theory]
    [InlineData(
        "\"https://evil.example/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"http://graph.microsoft.com/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://graph.microsoft.com:444/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://graph.microsoft.com@evil.example/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://user@graph.microsoft.com/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://graph.microsoft.com/v1.0/me/calendars/Other%3D/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://graph.microsoft.com/v1.0/me/calendars('Other%3D')/calendarView?$skip=1\""
    )]
    [InlineData(
        "\"https://graph.microsoft.com/v1.0/me/calendars('')/calendarView?$skip=1\""
    )]
    [InlineData("\"https://graph.microsoft.com/v1.0/me/messages?$skip=1\"")]
    [InlineData(
        "\"https://graph.microsoft.com/v1.0/me/calendars/AAMkCalendar%3D/calendarView\""
    )]
    [InlineData("\"/v1.0/me/calendars/AAMkCalendar%3D/calendarView?$skip=1\"")]
    [InlineData("null")]
    [InlineData("7")]
    public async Task ALinkThatIsNotTheNextPageIsRefused(string link)
    {
        _host.Server.Answer = _ =>
            StubHandler.Text("{\"value\":[],\"@odata.nextLink\":" + link + "}");

        await FailsAsync(CalendarFailure.Rejected);

        Assert.Single(_host.Server.Calls);
    }

    // The form Graph really sends, seen on 2026-12-29.
    [Theory]
    [InlineData("calendars('AAMkCalendar%3D')")]
    [InlineData("calendars('AAMkCalendar=')")]
    [InlineData("calendars(%27AAMkCalendar%3D%27)")]
    public async Task ALinkWithTheCalendarInBracketsIsFollowed(string calendar)
    {
        _host.Server.Answer = call =>
            call.Address.Query.Contains("$skip", StringComparison.Ordinal)
                ? Page(null, Event("AAMkSecond="))
                : Page(
                    $"https://graph.microsoft.com/v1.0/me/{calendar}/calendarView?$skip=500",
                    Event("AAMkFirst=")
                );

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Equal(2, window.Events.Length);
        Assert.True(window.IsComplete);
        Assert.Equal(
            View + "?$skip=500",
            _host.Server.Calls.Last().Address.AbsoluteUri
        );
    }

    [Fact]
    public async Task ALinkSeenBeforeIsRefused()
    {
        _host.Server.Answer = _ => Page(View + "?$skip=1");

        await FailsAsync(CalendarFailure.Rejected);

        Assert.Equal(2, _host.Server.Calls.Count);
    }

    [Fact]
    public async Task APageBoundNeverGivesAShortListOfCalendars()
    {
        int page = 0;
        _host.Server.Answer = _ =>
            Page(
                $"https://graph.microsoft.com/v1.0/me/calendars?$skip={++page}"
            );

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                _host.Reader.ListCalendarsAsync(Sample.Connection, null)
        );

        Assert.Equal(CalendarFailure.Rejected, error.Failure);
        Assert.Equal(100, page);
    }

    // At Havana the clocks went from 00:00 to 01:00 on this day. It is in the
    // past, so no later change of the rules moves it.
    [Theory]
    [InlineData("2023-03-12T05:00:00", "2023-03-12")]
    [InlineData("2023-03-12T06:00:00", null)]
    [InlineData("2023-03-12T04:59:59", null)]
    public void ADayWithoutAMidnightStartsLater(string value, string? day) =>
        Assert.Equal(
            day,
            GraphCalendarReader
                .Day(
                    DateTime.Parse(value, CultureInfo.InvariantCulture),
                    "UTC",
                    "America/Havana"
                )
                ?.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
        );

    // The server answers by the bounds it was given, and the wider ones do not
    // use up the limit.
    [Fact]
    public async Task WhatIsAtTheEdgesOfTheWindowIsRead()
    {
        JsonObject empty = Event("AAMkEmpty=");
        empty["start"] = Time("2027-03-01T00:00:00");
        empty["end"] = Time("2027-03-01T00:00:00");
        JsonObject before = Event("AAMkBefore=");
        before["start"] = Time("2027-02-28T22:00:00");
        before["end"] = Time("2027-02-28T23:00:00");
        // March 30 in New York, given in UTC: it starts there after the end of
        // the window.
        JsonObject day = Event("AAMkDay=");
        day["isAllDay"] = true;
        day["originalStartTimeZone"] = "America/New_York";
        day["start"] = Time("2027-03-30T04:00:00");
        day["end"] = Time("2027-03-31T04:00:00");
        _host.Server.Answer = call =>
        {
            Assert.Contains(
                "startDateTime=2027-02-28T10:00:00Z&endDateTime=2027-03-30T13:00:00Z&",
                call.Address.Query,
                StringComparison.Ordinal
            );
            return Page(null, before, empty, day);
        };

        CalendarWindow window = await _host.Reader.ReadAsync(
            Sample.Request() with
            {
                To = Sample.From.AddDays(29).AddHours(1),
                MaximumEvents = 2,
            }
        );

        Assert.Equal(
            ["AAMkEmpty=", "AAMkDay="],
            window.Events.Select(item => item.Id)
        );
        Assert.True(window.IsComplete);
    }

    [Fact]
    public async Task AnEventThatEndsBeforeItStartsIsCounted()
    {
        JsonObject backwards = Event("AAMkBackwards=");
        backwards["end"] = Time("2027-02-28T10:00:00");
        _host.Server.Answer = _ => Page(null, backwards);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Empty(window.Events);
        Assert.Equal(1, window.Unreadable);
        Assert.False(window.IsComplete);
    }

    [Fact]
    public async Task ReadingStopsAboveTheEventLimit()
    {
        _host.Server.Answer = _ =>
            Page(View + "?$skip=2", Event("AAMkOne="), Event("AAMkTwo="));

        CalendarWindow window = await _host.Reader.ReadAsync(
            Sample.Request() with
            {
                MaximumEvents = 1,
            }
        );

        Assert.Single(window.Events);
        Assert.False(window.IsComplete);
        Assert.Single(_host.Server.Calls);
    }

    [Theory]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("a?b")]
    [InlineData("a#b")]
    [InlineData("a%2e")]
    public async Task AnIdThatIsNoPathSegmentIsNotAskedFor(string id)
    {
        await FailsAsync(CalendarFailure.CalendarNotFound, id);

        Assert.Empty(_host.Server.Calls);
    }

    [Theory]
    [InlineData(HttpStatusCode.Forbidden, CalendarFailure.AccessDenied)]
    [InlineData(HttpStatusCode.NotFound, CalendarFailure.CalendarNotFound)]
    [InlineData(HttpStatusCode.RequestTimeout, CalendarFailure.Unavailable)]
    [InlineData(HttpStatusCode.BadGateway, CalendarFailure.Unavailable)]
    [InlineData(HttpStatusCode.BadRequest, CalendarFailure.Rejected)]
    [InlineData(HttpStatusCode.Found, CalendarFailure.Rejected)]
    [InlineData(HttpStatusCode.NoContent, CalendarFailure.Rejected)]
    public async Task AStatusBecomesAFailure(
        HttpStatusCode status,
        CalendarFailure failure
    )
    {
        _host.Server.Answer = _ => StubHandler.Text("SERVER-CANARY", status);

        CalendarException error = await FailsAsync(failure);

        Assert.Equal((int)status, error.StatusCode);
        Assert.DoesNotContain(
            "CANARY",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Theory]
    [InlineData("30", 30)]
    [InlineData("999999999", 86400)]
    public async Task ThrottlingTellsHowLongToWait(string header, int seconds)
    {
        _host.Server.Answer = _ =>
        {
            HttpResponseMessage response = StubHandler.Text(
                "{}",
                HttpStatusCode.TooManyRequests
            );
            response.Headers.TryAddWithoutValidation("Retry-After", header);
            return response;
        };

        CalendarException error = await FailsAsync(CalendarFailure.Throttled);

        Assert.Equal(TimeSpan.FromSeconds(seconds), error.RetryAfter);
    }

    [Theory]
    [InlineData(90, 90)]
    [InlineData(-90, 0)]
    public async Task ADateToWaitForIsCountedFromNow(int ahead, int seconds)
    {
        var clock = new ManualClock();
        using var server = new StubHandler();
        server.Answer = _ =>
        {
            HttpResponseMessage response = StubHandler.Text(
                "{}",
                HttpStatusCode.TooManyRequests
            );
            response.Headers.RetryAfter = new(clock.Now.AddSeconds(ahead));
            return response;
        };
        using var http = new CalendarHttp(server, clock);
        var reader = new GraphCalendarReader(http);

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                reader.ListCalendarsAsync(
                    new(
                        "token",
                        Sample.Connection,
                        null,
                        1,
                        CalendarProvider.MicrosoftGraph,
                        CalendarCapability.ListCalendars
                    ),
                    CancellationToken.None
                )
        );

        Assert.Equal(TimeSpan.FromSeconds(seconds), error.RetryAfter);
    }

    [Fact]
    public async Task ThePageBoundLeavesTheWindowIncomplete()
    {
        int page = 0;
        _host.Server.Answer = _ => Page(View + "?$skip=" + ++page);

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.False(window.IsComplete);
        Assert.Equal(500, page);
    }

    [Theory]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("{}")]
    [InlineData("{\"value\":{}}")]
    public async Task ABrokenAnswerIsRejected(string body)
    {
        _host.Server.Answer = _ => StubHandler.Text(body);

        await FailsAsync(CalendarFailure.Rejected);
    }

    [Fact]
    public async Task ATooLargeAnswerIsRejected()
    {
        _host.Server.Answer = _ =>
            StubHandler.Text(
                "{\"value\":[]}"
                    + new string(' ', CalendarHttp.MaximumJsonBytes)
            );

        await FailsAsync(CalendarFailure.Rejected);
    }

    [Fact]
    public async Task ANetworkErrorCarriesNoAddress()
    {
        _host.Server.Answer = call =>
            throw new HttpRequestException("to " + call.Address);

        CalendarException error = await FailsAsync(CalendarFailure.Unavailable);

        Assert.DoesNotContain(
            "AAMk",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task ARefusedTokenStartsTheReadingAgain()
    {
        _host.Server.Answer = call =>
        {
            if (!call.Address.Query.Contains("skip", StringComparison.Ordinal))
            {
                return Page(View + "?$skip=1", Event("AAMkOne="));
            }
            return call.Authorization.EndsWith('1')
                ? StubHandler.Text("{}", HttpStatusCode.Unauthorized)
                : Page(null);
        };

        CalendarWindow window = await _host.Reader.ReadAsync(Sample.Request());

        Assert.Single(window.Events);
        Assert.Equal(4, _host.Server.Calls.Count);
        Assert.Equal(["token-canary-1"], _host.Tokens.Invalidated);
    }

    private async Task<CalendarException> FailsAsync(
        CalendarFailure failure,
        string calendar = Sample.Calendar
    )
    {
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                _host.Reader.ReadAsync(Sample.Request(calendar))
        );
        Assert.Equal(failure, error.Failure);
        return error;
    }

    private static HttpResponseMessage Page(
        string? next,
        params JsonObject[] events
    )
    {
        var page = new JsonObject
        {
            ["value"] = new JsonArray([
                .. events.Select(item => item.DeepClone()),
            ]),
        };
        if (next is not null)
        {
            page["@odata.nextLink"] = next;
        }
        return StubHandler.Json(page);
    }

    private static JsonObject Time(string value, string zone = "UTC") =>
        new() { ["dateTime"] = value, ["timeZone"] = zone };

    private static JsonObject Event(string id) =>
        new()
        {
            ["id"] = id,
            ["changeKey"] = "change",
            ["isAllDay"] = false,
            ["start"] = Time("2027-03-02T09:00:00.0000000"),
            ["end"] = Time("2027-03-02T10:00:00.0000000"),
        };
}
