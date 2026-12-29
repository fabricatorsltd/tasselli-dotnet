using System.Net;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.Tests;

// What each provider needs of its own.
public sealed class ProviderPublishingTests
{
    private static readonly PublishedEvent Full = new(
        "key",
        "Title",
        CalendarTime.At(new(2027, 3, 1, 10, 0, 0, 500, TimeSpan.FromHours(1))),
        CalendarTime.At(new(2027, 3, 1, 11, 0, 0, TimeSpan.FromHours(1)))
    )
    {
        Description = "a <b>bold</b> & \"caf\u00E9\"\n\U0001F4C5",
        Location = "Room <1>",
        Availability = CalendarAvailability.Free,
        IsPrivate = true,
    };

    private static PublishedEvent WholeDay =>
        new(
            "key",
            "Day",
            CalendarTime.On(new(2027, 3, 2)),
            CalendarTime.On(new(2027, 3, 4))
        );

    [Fact]
    public async Task Google_gets_every_field_and_the_description_as_html()
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        string calendar = await host.CreateAsync();
        await host.PutAsync(Full);

        string id = CalendarEventKey.Of(calendar, "key");
        AssertJson(
            new JsonObject
            {
                ["id"] = id,
                ["status"] = "confirmed",
                ["summary"] = "Title",
                ["description"] =
                    "a &lt;b&gt;bold&lt;/b&gt; &amp; \"caf\u00E9\"\n\U0001F4C5",
                ["location"] = "Room <1>",
                ["start"] = new JsonObject
                {
                    ["dateTime"] = "2027-03-01T09:00:00Z",
                },
                ["end"] = new JsonObject
                {
                    ["dateTime"] = "2027-03-01T10:00:00Z",
                },
                ["transparency"] = "transparent",
                ["visibility"] = "private",
                ["reminders"] = new JsonObject { ["useDefault"] = false },
            },
            host.Server.Only.Events[id]
        );

        // Everything that is left out now goes away, and the day is a date.
        await host.PutAsync(WholeDay);
        AssertJson(
            new JsonObject
            {
                ["id"] = id,
                ["status"] = "confirmed",
                ["summary"] = "Day",
                ["description"] = "",
                ["location"] = "",
                ["start"] = new JsonObject { ["date"] = "2027-03-02" },
                ["end"] = new JsonObject { ["date"] = "2027-03-04" },
                ["transparency"] = "opaque",
                ["visibility"] = "default",
                ["reminders"] = new JsonObject { ["useDefault"] = false },
            },
            host.Server.Only.Events[id]
        );
        await host.PutAsync(Full);
        Assert.Equal(
            "2027-03-01T09:00:00Z",
            (string?)host.Server.Only.Events[id]["start"]!["dateTime"]
        );
    }

    [Fact]
    public async Task Graph_gets_every_field_and_the_description_as_text()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        string calendar = await host.CreateAsync();
        await host.PutAsync(Full);

        string key = CalendarEventKey.Of(calendar, "key");
        JsonObject item = Assert.Single(host.Server.Only.Shown);
        Assert.Equal(key, GraphPublishingServer.Key(item));
        var expected = new JsonObject
        {
            ["subject"] = "Title",
            ["body"] = new JsonObject
            {
                ["contentType"] = "text",
                ["content"] = Full.Description,
            },
            ["location"] = new JsonObject { ["displayName"] = "Room <1>" },
            ["start"] = Moment("2027-03-01T09:00:00"),
            ["end"] = Moment("2027-03-01T10:00:00"),
            ["isAllDay"] = false,
            ["showAs"] = "free",
            ["sensitivity"] = "private",
            ["isReminderOn"] = false,
        };
        AssertOwned(expected, item);

        await host.PutAsync(WholeDay);
        expected["subject"] = "Day";
        expected["body"]!["content"] = "";
        expected["location"]!["displayName"] = "";
        expected["start"] = Moment("2027-03-02T00:00:00");
        expected["end"] = Moment("2027-03-04T00:00:00");
        expected["isAllDay"] = true;
        expected["showAs"] = "busy";
        expected["sensitivity"] = "normal";
        AssertOwned(expected, Assert.Single(host.Server.Only.Shown));

        await host.PutAsync(Full);
        Assert.False((bool)item["isAllDay"]!);

        static JsonObject Moment(string value) =>
            new() { ["dateTime"] = value, ["timeZone"] = "UTC" };

        static void AssertOwned(JsonObject expected, JsonObject item)
        {
            JsonObject owned = item.DeepClone().AsObject();
            owned.Remove("transactionId");
            owned.Remove("recurrence");
            owned.Remove("singleValueExtendedProperties");
            AssertJson(expected, owned);
        }
    }

    [Theory]
    [InlineData(CalendarAvailability.Free, "transparent", "free")]
    [InlineData(CalendarAvailability.Tentative, "opaque", "tentative")]
    [InlineData(CalendarAvailability.Busy, "opaque", "busy")]
    [InlineData(CalendarAvailability.OutOfOffice, "opaque", "oof")]
    [InlineData(
        CalendarAvailability.WorkingElsewhere,
        "transparent",
        "workingElsewhere"
    )]
    public async Task Availability_has_a_value_at_each_provider(
        CalendarAvailability availability,
        string google,
        string graph
    )
    {
        PublishedEvent item = Full with { Availability = availability };
        using var first = new PublishingHost(CalendarProvider.Google);
        await first.CreateAsync();
        await first.PutAsync(item);
        Assert.Equal(
            google,
            (string?)Assert.Single(first.Server.Only.Shown)["transparency"]
        );
        using var second = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await second.CreateAsync();
        await second.PutAsync(item);
        Assert.Equal(
            graph,
            (string?)Assert.Single(second.Server.Only.Shown)["showAs"]
        );
    }

    [Fact]
    public async Task Google_that_notices_a_deletion_late_says_so_later()
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        await host.CreateAsync();
        host.Server.DeleteCalendars();
        ((GooglePublishingServer)host.Server).TakesAfterDeletion = 1;

        await host.PutAsync(Full);
        await PublishingHost.FailsAsync(CalendarFailure.CalendarNotFound, () =>
            host.PutAsync(Full)
        );
    }

    [Theory]
    [InlineData("rateLimitExceeded", CalendarFailure.Throttled)]
    [InlineData(
        "insufficientPermissions",
        CalendarFailure.AuthenticationRequired
    )]
    [InlineData("other", CalendarFailure.AccessDenied)]
    public async Task Google_explains_a_refused_write(
        string reason,
        CalendarFailure failure
    )
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        await host.CreateAsync();
        host.Server.RefuseOnce(
            _ => true,
            () => GooglePublishingServer.Error(HttpStatusCode.Forbidden, reason)
        );

        await PublishingHost.FailsAsync(failure, () => host.PutAsync(Full));
    }

    [Theory]
    [InlineData("primary")]
    [InlineData("..")]
    [InlineData("")]
    public async Task Google_cannot_name_a_calendar_that_is_not_new(string id)
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        host.Server.Before = _ =>
            Task.FromResult<HttpResponseMessage?>(
                PublishingServer.Json(
                    HttpStatusCode.OK,
                    new JsonObject { ["id"] = id }
                )
            );

        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.CreateAsync()
        );

        Assert.Null(host.Store.Row!.CalendarId);
    }

    [Fact]
    public async Task Graph_refuses_a_name_that_is_taken_and_takes_another()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        host.Server.Calendars["AAMkMine="] = new("Shifts");

        await PublishingHost.FailsAsync(CalendarFailure.NameTaken, () =>
            host.CreateAsync()
        );
        Assert.Null(host.Store.Row);

        await host.CreateAsync("Shifts 2");
        Assert.Equal(2, host.Server.Calendars.Count);
    }

    [Fact]
    public async Task Graph_keeps_one_of_the_copies_and_removes_them_all()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        var server = (GraphPublishingServer)host.Server;
        await host.CreateAsync();
        await host.PutAsync(Full);
        string first = Assert.Single(server.Only.Events).Key;
        string copy = server.Copy(first);

        await host.PutAsync(WholeDay);
        (string id, JsonObject item) = Assert.Single(server.Only.Events);
        Assert.Equal(new[] { first, copy }.Min(StringComparer.Ordinal), id);
        Assert.Equal("Day", (string?)item["subject"]);

        server.Copy(id);
        server.PagesEmpty = true;
        await host.RemoveAsync();
        Assert.Empty(server.Only.Events);
    }

    [Fact]
    public async Task Graph_that_creates_four_events_at_once_is_left_with_one()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        var server = (GraphPublishingServer)host.Server;
        await host.CreateAsync();
        server.TakesRepeatedIds = true;
        // None of the four finds an event.
        server.Gather(4, call => call.Method == HttpMethod.Get);

        await Task.WhenAll(
            Enumerable
                .Range(1, 4)
                .Select(at =>
                    host.PutAsync(
                        Full with
                        {
                            Title = "Title " + at,
                            Location = "Room " + at,
                        }
                    )
                )
        );

        Assert.Equal(4, host.Count(call => call.Creates("events")));
        JsonObject only = Assert.Single(server.Only.Events).Value;
        Assert.Equal(
            ((string)only["subject"]!)["Title ".Length..],
            ((string)only["location"]!["displayName"]!)["Room ".Length..]
        );
    }

    // Before the write, and between the moment it is found and the change.
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Graph_leaves_an_event_that_a_person_moved_and_writes_another(
        bool meanwhile
    )
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        var server = (GraphPublishingServer)host.Server;
        await host.CreateAsync();
        PublishedCalendar mine = server.Only;
        await host.PutAsync(Full);
        string before = Assert.Single(mine.Events).Value.ToJsonString();
        PublishedCalendar? other = meanwhile ? null : server.Move();
        server.Before = call =>
        {
            if (call.Method == HttpMethod.Patch)
            {
                other ??= server.Move();
            }
            return Task.FromResult<HttpResponseMessage?>(null);
        };

        await host.PutAsync(WholeDay);
        await host.PutAsync(WholeDay);

        Assert.Equal(
            "Day",
            (string?)Assert.Single(mine.Events).Value["subject"]
        );
        Assert.Equal(before, Assert.Single(other!.Events).Value.ToJsonString());
        await host.RemoveAsync();
        Assert.Empty(mine.Events);
        Assert.Single(other.Events);
    }

    // Such as one of a mailbox that does not answer now.
    [Theory]
    [InlineData("MailboxNotEnabledForRESTAPI")]
    [InlineData("")]
    public async Task Graph_that_does_not_find_the_mailbox_has_not_lost_the_calendar(
        string code
    )
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        string calendar = await host.CreateAsync();
        await host.PutAsync(Full);
        host.Server.Before = _ =>
            Task.FromResult<HttpResponseMessage?>(
                code.Length > 0
                    ? GraphPublishingServer.Error(HttpStatusCode.NotFound, code)
                    : new(HttpStatusCode.NotFound)
            );
        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => host.RemoveAsync(),
                () => host.PutAsync(Full),
                host.DeleteAsync,
                () => host.CreateAsync(),
            }
        )
        {
            await PublishingHost.FailsAsync(CalendarFailure.Unavailable, call);
        }

        host.Server.Before = null;
        Assert.Equal(calendar, await host.CreateAsync());
        Assert.Single(host.Server.Only.Events);
    }

    [Fact]
    public async Task Graph_without_a_mailbox_is_no_missing_calendar()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        host.Server.Before = _ =>
            Task.FromResult<HttpResponseMessage?>(
                GraphPublishingServer.Error(
                    HttpStatusCode.NotFound,
                    "MailboxNotEnabledForRESTAPI"
                )
            );

        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            host.CreateAsync()
        );
    }

    // Two changes at once: Graph refuses one of them.
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task Graph_that_refuses_a_change_at_once_leaves_no_copy(
        int times
    )
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        var server = (GraphPublishingServer)host.Server;
        await host.CreateAsync();
        await host.PutAsync(Full);
        server.Copy(Assert.Single(server.Only.Events).Key);
        int left = times;
        server.Before = call =>
            Task.FromResult(
                call.Method == HttpMethod.Patch && left-- > 0
                    ? GraphPublishingServer.Error(
                        HttpStatusCode.PreconditionFailed,
                        "ErrorIrresolvableConflict"
                    )
                    : null
            );

        if (times == 1)
        {
            await host.PutAsync(WholeDay);
        }
        else
        {
            await PublishingHost.FailsAsync(CalendarFailure.Conflict, () =>
                host.PutAsync(WholeDay)
            );
        }

        Assert.Equal(
            times == 1 ? "Day" : Full.Title,
            (string?)Assert.Single(server.Only.Events).Value["subject"]
        );
    }

    [Fact]
    public async Task Graph_that_never_removes_an_event_does_not_say_it_did()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        await host.PutAsync(Full);
        host.Server.Before = call =>
            Task.FromResult(
                call.Method == HttpMethod.Delete
                    ? GraphPublishingServer.Error(
                        HttpStatusCode.BadRequest,
                        "ErrorInvalidRequest"
                    )
                    : null
            );

        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.RemoveAsync()
        );

        Assert.Single(host.Server.Only.Events);
    }

    // Google cuts at the same length without a word, also inside an entity.
    [Fact]
    public async Task Google_gets_a_long_description_cut_between_characters()
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        await host.CreateAsync();

        await host.PutAsync(
            Full with
            {
                Description = "a" + new string('&', 8000),
            }
        );

        string sent = (string)
            Assert.Single(host.Server.Only.Shown)["description"]!;
        Assert.Equal(8191, sent.Length);
        Assert.EndsWith("&amp;", sent, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Google_that_loses_an_event_it_just_had_keeps_the_calendar()
    {
        using var host = new PublishingHost(CalendarProvider.Google);
        await host.CreateAsync();
        host.Server.Before = call =>
            Task.FromResult(
                call.Method == HttpMethod.Put
                    ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : call.Method == HttpMethod.Post
                    ? new HttpResponseMessage(HttpStatusCode.Conflict)
                : null
            );

        await PublishingHost.FailsAsync(CalendarFailure.Conflict, () =>
            host.PutAsync(Full)
        );
    }

    [Fact]
    public async Task Graph_ends_the_series_that_a_person_made_of_an_event()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        await host.PutAsync(Full);
        JsonObject item = Assert.Single(host.Server.Only.Events).Value;
        item["recurrence"] = new JsonObject();

        await host.PutAsync(Full);

        Assert.True(item.ContainsKey("recurrence"));
        Assert.Null(item["recurrence"]);
    }

    // An empty page with a link to another says nothing yet.
    [Fact]
    public async Task Graph_is_read_to_the_last_page()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        await host.PutAsync(Full);
        ((GraphPublishingServer)host.Server).PagesEmpty = true;

        await host.PutAsync(Full);

        Assert.Equal(1, host.Count(call => call.Creates("events")));
    }

    [Theory]
    [InlineData(1, null)]
    [InlineData(2, CalendarFailure.Conflict)]
    public async Task Graph_looks_again_once_for_an_event_that_went_away(
        int times,
        CalendarFailure? failure
    )
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        await host.PutAsync(Full);
        int left = times;
        host.Server.Before = call =>
        {
            if (
                call.Method == HttpMethod.Patch
                && Interlocked.Decrement(ref left) >= 0
            )
            {
                host.Server.Only.Events.Clear();
                if (times > 1)
                {
                    return Task.FromResult<HttpResponseMessage?>(
                        GraphPublishingServer.Error(
                            HttpStatusCode.NotFound,
                            "ErrorItemNotFound"
                        )
                    );
                }
            }
            return Task.FromResult<HttpResponseMessage?>(null);
        };

        if (failure is { } expected)
        {
            await PublishingHost.FailsAsync(expected, () =>
                host.PutAsync(Full)
            );
        }
        else
        {
            await host.PutAsync(Full);
            Assert.Single(host.Server.Only.Events);
        }
    }

    [Fact]
    public async Task Graph_that_never_takes_an_event_rejects_it()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        host.Server.Before = call =>
            Task.FromResult(
                call.Method == HttpMethod.Patch
                    ? GraphPublishingServer.Error(
                        HttpStatusCode.BadRequest,
                        "ErrorInvalidRequest"
                    )
                    : null
            );

        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.PutAsync(Full)
        );

        Assert.Equal(2, host.Count(call => call.Method == HttpMethod.Patch));
    }

    // A malformed id is no event that somebody removed.
    [Fact]
    public async Task Graph_removes_an_event_or_says_that_it_did_not()
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        await host.PutAsync(Full);
        host.Server.RefuseOnce(
            call => call.Method == HttpMethod.Delete,
            () =>
                GraphPublishingServer.Error(
                    HttpStatusCode.BadRequest,
                    "ErrorInvalidIdMalformed"
                )
        );
        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.RemoveAsync()
        );

        host.Server.RefuseOnce(
            call => call.Method == HttpMethod.Delete,
            () =>
                GraphPublishingServer.Error(
                    HttpStatusCode.BadRequest,
                    "ErrorInvalidRequest"
                )
        );
        await host.RemoveAsync();
    }

    [Theory]
    [InlineData("../../events/x")]
    [InlineData("")]
    public async Task Graph_cannot_lead_a_write_out_of_the_calendar(string id)
    {
        using var host = new PublishingHost(CalendarProvider.MicrosoftGraph);
        await host.CreateAsync();
        host.Server.Before = call =>
            Task.FromResult(
                call.Method == HttpMethod.Get
                    ? PublishingServer.Json(
                        HttpStatusCode.OK,
                        new JsonObject
                        {
                            ["value"] = new JsonArray(
                                new JsonObject { ["id"] = id }
                            ),
                        }
                    )
                    : null
            );
        int before = host.Server.Calls.Count;

        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.PutAsync(Full)
        );
        await PublishingHost.FailsAsync(CalendarFailure.Rejected, () =>
            host.RemoveAsync()
        );

        Assert.Equal(before + 2, host.Server.Calls.Count);
    }

    private static void AssertJson(JsonObject expected, JsonObject actual) =>
        Assert.True(
            JsonNode.DeepEquals(expected, actual),
            actual.ToJsonString()
        );
}
