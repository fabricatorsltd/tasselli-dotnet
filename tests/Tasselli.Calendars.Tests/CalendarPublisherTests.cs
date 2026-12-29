using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Calendars;
using Tasselli.Calendars.Google;
using Tasselli.Integrations.Tests;

namespace Tasselli.Calendars.Tests;

// What both providers have in common.
public sealed class CalendarPublisherTests
{
    private const CalendarProvider Google = CalendarProvider.Google;
    private const CalendarProvider Graph = CalendarProvider.MicrosoftGraph;

    public static TheoryData<CalendarProvider> Providers => [Google, Graph];

    public static TheoryData<string> WrongEvents =>
        [.. Wrong().Select(item => item.Name)];

    [Theory, MemberData(nameof(Providers))]
    public async Task The_calendar_is_created_once_and_keeps_its_name(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);

        string id = await host.CreateAsync();
        Assert.Equal(id, host.Store.Row!.CalendarId);
        Assert.Equal(id, await host.CreateAsync("Another name"));

        Assert.Equal("Shifts", host.Server.Only.Name);
        Assert.Equal(1, host.Count(call => call.Creates("calendars")));
        // The reader lists the id of a request without this header.
        Assert.Empty(host.Server.Calls.First().Prefer);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task Of_two_creations_at_once_one_makes_the_calendar(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        var entered = new TaskCompletionSource();
        var goes = new TaskCompletionSource();
        host.Server.Before = async _ =>
        {
            entered.TrySetResult();
            await goes.Task;
            return null;
        };

        Task<string> first = host.CreateAsync();
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await PublishingHost.FailsAsync(CalendarFailure.Conflict, () =>
            host.CreateAsync()
        );
        // Nothing to write to yet: the next step of the host is the creation.
        await PublishingHost.FailsAsync(CalendarFailure.CalendarNotFound, () =>
            host.PutAsync(PublishingHost.Item())
        );
        await PublishingHost.FailsAsync(
            CalendarFailure.Conflict,
            host.DeleteAsync
        );
        goes.SetResult();

        Assert.Equal(await first, await host.CreateAsync());
        Assert.Single(host.Server.Calendars);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_creation_that_comes_late_gets_the_calendar_of_the_other(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        host.Store.Reserving = () => host.Store.Plant("AAMkOther=");

        Assert.Equal("AAMkOther=", await host.CreateAsync());

        Assert.Empty(host.Server.Calls);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_deleted_calendar_is_created_again_on_request(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        string first = await host.CreateAsync();
        await host.PutAsync(PublishingHost.Item());
        host.Server.DeleteCalendars();

        await PublishingHost.FailsAsync(CalendarFailure.CalendarNotFound, () =>
            host.PutAsync(PublishingHost.Item())
        );
        Assert.Empty(host.Server.Calendars);
        await host.RemoveAsync();

        Assert.NotEqual(first, await host.CreateAsync());
        await host.PutAsync(PublishingHost.Item());
        Assert.Single(host.Server.Only.Shown);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_deletion_takes_the_calendar_and_can_be_repeated(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.DeleteAsync();
        Assert.Empty(host.Server.Calls);

        await host.CreateAsync();
        await host.DeleteAsync();
        Assert.Empty(host.Server.Calendars);
        Assert.Null(host.Store.Row);

        await host.CreateAsync();
        host.Server.DeleteCalendars();
        await host.DeleteAsync();
        Assert.Null(host.Store.Row);
        int calls = host.Server.Calls.Count;
        await host.DeleteAsync();
        await host.RemoveAsync();
        Assert.Equal(calls, host.Server.Calls.Count);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_refused_deletion_keeps_the_calendar(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        string id = await host.CreateAsync();
        host.Server.RefuseOnce(
            _ => true,
            () => new(HttpStatusCode.ServiceUnavailable)
        );

        await PublishingHost.FailsAsync(
            CalendarFailure.Unavailable,
            host.DeleteAsync
        );

        Assert.Equal(id, host.Store.Row!.CalendarId);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task An_event_is_written_restored_and_removed(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync();
        PublishedEvent item = PublishingHost.Item() with
        {
            Description = "Text",
        };
        string title = provider == Google ? "summary" : "subject";

        await host.PutAsync(item);
        JsonObject written = Assert.Single(host.Server.Only.Shown);
        Assert.Equal("Title", (string?)written[title]);
        written[title] = "The person's";
        await host.PutAsync(item);
        written = Assert.Single(host.Server.Only.Shown);
        Assert.Equal("Title", (string?)written[title]);

        await host.RemoveAsync();
        await host.RemoveAsync();
        await host.RemoveAsync("never written");
        Assert.Empty(host.Server.Only.Shown);

        // The provider still knows the name of the removed event.
        await host.PutAsync(item);
        Assert.Single(host.Server.Only.Shown);
        await host.PutAsync(PublishingHost.Item("another"));
        Assert.Equal(2, host.Server.Only.Shown.Count());
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task Four_writers_at_once_leave_one_whole_event(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync();
        HttpMethod first = provider == Google ? HttpMethod.Put : HttpMethod.Get;
        host.Server.Gather(4, call => call.Method == first);

        await Task.WhenAll(
            Enumerable
                .Range(1, 4)
                .Select(at =>
                    host.PutAsync(
                        PublishingHost.Item() with
                        {
                            Title = "Title " + at,
                            Location = "Room " + at,
                        }
                    )
                )
        );

        JsonObject only = Assert.Single(host.Server.Only.Shown);
        string title = (string)
            only[provider == Google ? "summary" : "subject"]!;
        string room =
            provider == Google
                ? (string)only["location"]!
                : (string)only["location"]!["displayName"]!;
        Assert.Equal(title["Title ".Length..], room["Room ".Length..]);
        Assert.Equal(4, host.Count(call => call.Creates("events")));
    }

    // Graph gives the second writer the event of the first one unchanged.
    [Theory, MemberData(nameof(Providers))]
    public async Task The_later_of_two_writers_that_create_wins(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync();
        host.Server.Before = async call =>
        {
            if (call.Creates("events"))
            {
                host.Server.Before = null;
                await host.PutAsync(PublishingHost.Item());
            }
            return null;
        };

        await host.PutAsync(PublishingHost.Item() with { Title = "Later" });

        Assert.Equal(
            "Later",
            (string?)
                Assert.Single(host.Server.Only.Shown)[
                    provider == Google ? "summary" : "subject"
                ]
        );
    }

    [Theory]
    [InlineData(Google, "a/b")]
    [InlineData(Google, "..")]
    [InlineData(Google, "../../primary/events/x")]
    [InlineData(Google, "%2F..%2F")]
    [InlineData(Google, "' or 1 eq 1 or '\"")]
    [InlineData(Google, "\U0001F4C5 caf\u00E9")]
    [InlineData(Google, "?sendUpdates=all#")]
    [InlineData(Graph, "a/b")]
    [InlineData(Graph, "..")]
    [InlineData(Graph, "../../../events/x")]
    [InlineData(Graph, "%2F..%2F")]
    [InlineData(Graph, "' or 1 eq 1 or '\"")]
    [InlineData(Graph, "\U0001F4C5 caf\u00E9")]
    [InlineData(Graph, "')&$filter=")]
    public async Task No_key_leaves_the_calendar_or_the_host(
        CalendarProvider provider,
        string key
    )
    {
        using var host = new PublishingHost(provider);
        string calendar = await host.CreateAsync();
        int before = host.Server.Calls.Count;

        await host.PutAsync(PublishingHost.Item(key));
        await host.PutAsync(PublishingHost.Item(key));
        Assert.Single(host.Server.Only.Shown);
        await host.RemoveAsync(key);
        Assert.Empty(host.Server.Only.Shown);

        string under =
            (
                provider == Google
                    ? "https://www.googleapis.com/calendar/v3/calendars/"
                    : "https://graph.microsoft.com/v1.0/me/calendars/"
            )
            + Uri.EscapeDataString(calendar)
            + "/events";
        Assert.All(host.Server.Calls.Skip(before), call =>
        {
            Assert.StartsWith(
                under,
                call.Address.AbsoluteUri,
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                Uri.EscapeDataString(key),
                call.Address.AbsoluteUri[under.Length..],
                StringComparison.Ordinal
            );
            Assert.DoesNotContain(
                JsonValue.Create(key).ToJsonString(),
                call.Body?.ToJsonString() ?? "",
                StringComparison.Ordinal
            );
        });
    }

    // Whatever the authority says, no call takes a calendar from it.
    [Theory, MemberData(nameof(Providers))]
    public async Task The_calendars_of_the_authority_change_nothing(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        string calendar = await host.CreateAsync();
        host.Authority.Readable = ["primary", "../events"];

        await host.PutAsync(PublishingHost.Item());

        Assert.All(host.Server.Calls.Skip(1), call =>
            Assert.Contains(
                "/calendars/" + Uri.EscapeDataString(calendar) + "/events",
                call.Address.AbsoluteUri,
                StringComparison.Ordinal
            )
        );
    }

    [Theory]
    [InlineData(Google, "primary")]
    [InlineData(Google, "PRIMARY")]
    [InlineData(Google, ".")]
    [InlineData(Google, "..")]
    [InlineData(Graph, "..")]
    [InlineData(Graph, "AAMk/../../events")]
    [InlineData(Graph, "AAMk')")]
    public async Task A_stored_id_that_could_be_another_calendar_reaches_nothing(
        CalendarProvider provider,
        string stored
    )
    {
        using var host = new PublishingHost(provider);
        host.Store.Plant(stored);

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => host.CreateAsync(),
                host.DeleteAsync,
                () => host.PutAsync(PublishingHost.Item()),
                () => host.RemoveAsync(),
            }
        )
        {
            await PublishingHost.FailsAsync(
                CalendarFailure.InvalidConfiguration,
                call
            );
        }

        Assert.Empty(host.Server.Calls);
        Assert.Equal(stored, host.Store.Row!.CalendarId);
    }

    [Theory]
    [InlineData("consent", CalendarFailure.AuthenticationRequired)]
    [InlineData("authority", CalendarFailure.AccessDenied)]
    [InlineData("connection", CalendarFailure.AccessDenied)]
    [InlineData("database", CalendarFailure.AccessDenied)]
    [InlineData("account", CalendarFailure.InvalidConfiguration)]
    public async Task Every_call_needs_the_authority_and_the_consent(
        string without,
        CalendarFailure failure
    )
    {
        const CalendarCapability reading =
            CalendarCapability.Read | CalendarCapability.ListCalendars;
        using var host = new PublishingHost(Google);
        await host.CreateAsync();
        int calls = host.Server.Calls.Count;
        int asked = host.Store.Asked;
        Func<CalendarConnection?, CalendarConnection?> right =
            host.Authority.Answer;
        switch (without)
        {
            case "consent":
                host.Tokens.Covers = reading;
                break;
            case "authority":
                host.Authority.Capabilities = reading;
                break;
            default:
                host.Authority.Answer = connection =>
                    without switch
                    {
                        "connection" => right(connection)! with
                        {
                            Id = "Connection",
                        },
                        "database" => right(connection)! with
                        {
                            DatabaseIndex = 2,
                        },
                        _ => connection,
                    };
                break;
        }

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => host.CreateAsync(),
                host.DeleteAsync,
                () => host.PutAsync(PublishingHost.Item()),
                () => host.RemoveAsync(),
            }
        )
        {
            await PublishingHost.FailsAsync(failure, call);
        }

        Assert.Equal(calls, host.Server.Calls.Count);
        Assert.Equal(asked, host.Store.Asked);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_refused_token_is_renewed_once_in_a_call(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        host.Server.RefuseOnce(
            _ => true,
            () => new(HttpStatusCode.Unauthorized)
        );
        // Without a second reservation, which would find the first.
        await host.CreateAsync();
        Assert.Equal(["token-canary-2"], host.Tokens.Invalidated);

        host.Server.RefuseOnce(
            _ => true,
            () => new(HttpStatusCode.Unauthorized)
        );
        await host.PutAsync(PublishingHost.Item());
        Assert.Single(host.Server.Only.Shown);

        int before = host.Server.Calls.Count;
        host.Server.Before = _ =>
            Task.FromResult<HttpResponseMessage?>(
                new(HttpStatusCode.Unauthorized)
            );
        await PublishingHost.FailsAsync(
            CalendarFailure.AuthenticationRequired,
            () => host.PutAsync(PublishingHost.Item())
        );
        Assert.Equal(before + 2, host.Server.Calls.Count);
    }

    [Theory]
    [InlineData(401, CalendarFailure.AuthenticationRequired, true)]
    [InlineData(403, CalendarFailure.AccessDenied, true)]
    [InlineData(429, CalendarFailure.Throttled, true)]
    [InlineData(400, CalendarFailure.Rejected, true)]
    [InlineData(408, CalendarFailure.Unavailable, false)]
    [InlineData(503, CalendarFailure.Unavailable, false)]
    [InlineData(302, CalendarFailure.Rejected, false)]
    [InlineData(200, CalendarFailure.Rejected, false)]
    public async Task Only_a_refused_creation_frees_the_reservation(
        int status,
        CalendarFailure failure,
        bool isFree
    )
    {
        using var host = new PublishingHost(Google);
        host.Server.Before = _ =>
            Task.FromResult<HttpResponseMessage?>(
                PublishingServer.Json((HttpStatusCode)status, new JsonObject())
            );

        await PublishingHost.FailsAsync(failure, () => host.CreateAsync());

        Assert.Equal(isFree, host.Store.Row is null);
        host.Server.Before = null;
        if (!isFree)
        {
            await PublishingHost.FailsAsync(CalendarFailure.Conflict, () =>
                host.CreateAsync()
            );
            host.Store.Now += CalendarPublication.ReservedFor;
        }
        await host.CreateAsync();
    }

    // The token of the second try does not come: nothing was created.
    [Fact]
    public async Task A_token_that_fails_frees_the_reservation()
    {
        using var host = new PublishingHost(Google);
        host.Tokens.Make = (connection, asked) =>
            asked > 1
                ? throw new CalendarException(CalendarFailure.Unavailable)
                : Token(connection, "token");

        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            host.CreateAsync()
        );

        Assert.Empty(host.Server.Calls);
        Assert.Null(host.Store.Row);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_creation_without_an_answer_keeps_the_reservation(
        bool cancelled
    )
    {
        var clock = new StepClock();
        using var host = new PublishingHost(Google, clock);
        using var source = new CancellationTokenSource();
        var entered = new TaskCompletionSource();
        host.Server.After = async _ =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.Infinite, source.Token)
                .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        };

        Task<string> creating = host.CreateAsync(
            cancellationToken: cancelled ? source.Token : default
        );
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        if (cancelled)
        {
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                creating
            );
        }
        else
        {
            clock.Advance(TimeSpan.FromSeconds(60));
            await source.CancelAsync();
            await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
                creating
            );
        }

        // The calendar is there, and nobody knows its id.
        Assert.Single(host.Server.Calendars);
        Assert.Null(
            Assert.IsType<CalendarPublication>(host.Store.Row).CalendarId
        );
        // An expired reservation is in nobody's way.
        host.Store.Now += CalendarPublication.ReservedFor;
        await host.DeleteAsync();
        Assert.Null(host.Store.Row);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_caller_that_leaves_after_the_answer_loses_nothing(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        using var source = new CancellationTokenSource();
        host.Store.Completing = source.Cancel;

        string id = await host.CreateAsync(cancellationToken: source.Token);

        Assert.Equal(id, host.Store.Row!.CalendarId);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_calendar_that_cannot_be_stored_is_deleted(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        host.Store.Completing = () =>
            throw new InvalidOperationException("STORE-CANARY");
        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            host.CreateAsync()
        );
        Assert.Empty(host.Server.Calendars);
        Assert.Null(host.Store.Row);

        // An erasure took the reservation.
        host.Store.Completing = host.Store.Clear;
        await PublishingHost.FailsAsync(CalendarFailure.Conflict, () =>
            host.CreateAsync()
        );
        Assert.Empty(host.Server.Calendars);

        // When the deletion fails too, the first failure is told, and the
        // reservation keeps others away.
        host.Store.Completing = () =>
            throw new CalendarException(CalendarFailure.Unavailable);
        host.Server.RefuseOnce(
            call => call.Method == HttpMethod.Delete,
            () => new(HttpStatusCode.Forbidden)
        );
        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            host.CreateAsync()
        );
        Assert.Single(host.Server.Calendars);
        Assert.NotNull(host.Store.Row);
    }

    [Fact]
    public async Task A_consent_that_ends_meanwhile_asks_the_person_again()
    {
        using var host = new PublishingHost(Google);
        host.Store.IsEnded = true;

        await PublishingHost.FailsAsync(
            CalendarFailure.AuthenticationRequired,
            () => host.CreateAsync()
        );

        Assert.Empty(host.Server.Calls);
    }

    // The token of a consent that ended elsewhere can still be held.
    [Theory, MemberData(nameof(Providers))]
    public async Task Without_a_consent_nothing_is_said_to_be_removed(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync();
        await host.PutAsync(PublishingHost.Item());
        host.Store.IsEnded = true;
        int before = host.Server.Calls.Count;

        foreach (
            Func<Task> call in new Func<Task>[]
            {
                () => host.RemoveAsync(),
                host.DeleteAsync,
                () => host.PutAsync(PublishingHost.Item()),
                () => host.CreateAsync(),
            }
        )
        {
            await PublishingHost.FailsAsync(
                CalendarFailure.AuthenticationRequired,
                call
            );
        }

        Assert.Equal(before, host.Server.Calls.Count);
        Assert.NotNull(host.Store.Row);
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task A_throttled_write_is_not_repeated(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync();
        foreach (
            Func<Task> write in new Func<Task>[]
            {
                () => host.PutAsync(PublishingHost.Item()),
                () => host.RemoveAsync(),
            }
        )
        {
            int before = host.Server.Calls.Count;
            host.Server.RefuseOnce(_ => true, PublishingServer.Throttled);
            CalendarException error = await PublishingHost.FailsAsync(
                CalendarFailure.Throttled,
                write
            );
            Assert.Equal(TimeSpan.FromSeconds(17), error.RetryAfter);
            Assert.Equal(before + 1, host.Server.Calls.Count);
        }
    }

    [Fact]
    public async Task The_time_limit_of_a_write_is_unavailable()
    {
        var clock = new StepClock();
        using var host = new PublishingHost(Google, clock);
        await host.CreateAsync();
        var entered = new TaskCompletionSource();
        host.Server.Before = async _ =>
        {
            entered.SetResult();
            await Task.Delay(Timeout.Infinite);
            return null;
        };

        Task writing = host.PutAsync(PublishingHost.Item());
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        clock.Advance(TimeSpan.FromSeconds(60));

        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            writing
        );
    }

    [Theory, MemberData(nameof(WrongEvents))]
    public async Task An_invalid_event_reaches_nothing(string name)
    {
        using var host = new PublishingHost(Google);
        host.Authority.Failure = new InvalidOperationException("asked");

        ArgumentException error = await Assert.ThrowsAsync<ArgumentException>(
            () =>
                host.PutAsync(Wrong().Single(item => item.Name == name).Item)
        );

        Assert.DoesNotContain(
            "CANARY",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task The_longest_event_is_written()
    {
        using var host = new PublishingHost(Google);
        await host.CreateAsync();

        await host.PutAsync(
            new(
                new string('k', 200),
                new string('t', 1024),
                CalendarTime.On(new(2027, 1, 1)),
                CalendarTime.On(new(2028, 1, 2))
            )
            {
                Location = new string('l', 1024),
                Description = "a\r\n\tb\u2028" + new string('d', 8186),
            }
        );
        await host.PutAsync(
            PublishingHost.Item("no length") with
            {
                End = CalendarTime.At(Sample.From),
            }
        );

        Assert.Equal(2, host.Server.Only.Shown.Count());
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("two\nlines")]
    [InlineData("two\u2028lines")]
    [InlineData("long")]
    public async Task An_invalid_name_or_key_reaches_nothing(string text)
    {
        using var host = new PublishingHost(Google);
        host.Authority.Failure = new InvalidOperationException("asked");
        text = text == "long" ? new string('a', 201) : text;

        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.CreateAsync(text)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.RemoveAsync(text)
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            host.Publisher.DeleteCalendarAsync("", null)
        );
    }

    // A change here loses every event that was written before it.
    [Fact]
    public void The_key_of_an_event_never_changes()
    {
        Assert.Equal(
            "da405d9119272f005de3a0ccd547bcdd8b7d47a13810021952abe6d5a68d3eb6",
            CalendarEventKey.Of("calendar", "key")
        );
        string[] keys =
        [
            CalendarEventKey.Of("calendar", "key"),
            CalendarEventKey.Of("calendark", "ey"),
            CalendarEventKey.Of("calendar", "Key"),
            CalendarEventKey.Of("Calendar", "key"),
            CalendarEventKey.Of("calendar", "key "),
        ];
        Assert.Equal(keys.Length, keys.Distinct().Count());
    }

    [Theory, MemberData(nameof(Providers))]
    public async Task Nothing_of_an_event_is_in_a_failure(
        CalendarProvider provider
    )
    {
        using var host = new PublishingHost(provider);
        await host.CreateAsync("NAME-CANARY");
        PublishedEvent item = PublishingHost.Item("KEY-CANARY") with
        {
            Title = "TITLE-CANARY",
            Description = "TEXT-CANARY",
            Location = "PLACE-CANARY",
        };
        // FailsAsync looks for them.
        foreach (int status in new[] { 400, 403, 409, 412, 500 })
        {
            host.Server.Before = _ =>
                Task.FromResult<HttpResponseMessage?>(
                    GooglePublishingServer.Error(
                        (HttpStatusCode)status,
                        "ANSWER-CANARY"
                    )
                );
            await PublishingHost.FailsAsync(
                status switch
                {
                    400 => CalendarFailure.Rejected,
                    403 => CalendarFailure.AccessDenied,
                    409 or 412 when provider == Google =>
                        CalendarFailure.Conflict,
                    // The first request of Graph reads.
                    409 or 412 => CalendarFailure.Rejected,
                    _ => CalendarFailure.Unavailable,
                },
                () => host.PutAsync(item)
            );
        }
        host.Server.Before = _ =>
            throw new HttpRequestException("ADDRESS-CANARY");
        await PublishingHost.FailsAsync(CalendarFailure.Unavailable, () =>
            host.PutAsync(item)
        );
        Assert.Equal("[calendar publisher]", host.Publisher.ToString());
    }

    // Other tests count at the same time, so the values are not compared.
    [Fact]
    public async Task The_metrics_name_the_provider_and_the_failure_alone()
    {
        ConcurrentQueue<(string Name, string Tag, string? Value)> seen = [];
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, listening) =>
        {
            if (
                instrument.Name.StartsWith(
                    "tasselli.calendars.publish",
                    StringComparison.Ordinal
                )
            )
            {
                listening.EnableMeasurementEvents(instrument);
            }
        };
        listener.SetMeasurementEventCallback<long>(
            (instrument, _, tags, _) =>
            {
                foreach (KeyValuePair<string, object?> tag in tags)
                {
                    seen.Enqueue(
                        (instrument.Name, tag.Key, tag.Value?.ToString())
                    );
                }
            }
        );
        listener.Start();
        using var host = new PublishingHost(Google);

        await PublishingHost.FailsAsync(CalendarFailure.CalendarNotFound, () =>
            host.PutAsync(PublishingHost.Item())
        );

        Assert.Equal(
            [
                "tasselli.calendars.publish_calls",
                "tasselli.calendars.publish_failures",
            ],
            seen.Select(item => item.Name)
                .Distinct()
                .Order(StringComparer.Ordinal)
        );
        Assert.All(seen, item =>
            Assert.True(
                item.Tag == "provider"
                    && Enum.TryParse<CalendarProvider>(item.Value, out _)
                    || item.Tag == "failure"
                        && Enum.TryParse<CalendarFailure>(item.Value, out _)
            )
        );
    }

    [Fact]
    public async Task A_host_that_does_not_publish_sees_nothing()
    {
        await using ServiceProvider reads = new ServiceCollection()
            .AddTasselliGoogleCalendars()
            .AddSingleton<ICalendarConnectionAuthority>(new FakeAuthority())
            .BuildServiceProvider();
        Assert.NotNull(reads.GetService<ICalendarReader>());
        Assert.Null(reads.GetService<ICalendarPublisher>());
        reads.GetService<IStartupValidator>()?.Validate();
    }

    [Theory]
    [InlineData("tokens")]
    [InlineData("authority")]
    [InlineData("store")]
    [InlineData("nothing")]
    public async Task A_start_without_what_publishing_needs_fails(
        string missing
    )
    {
        HostApplicationBuilder builder =
            Microsoft.Extensions.Hosting.Host.CreateEmptyApplicationBuilder(
                new()
            );
        builder
            .Services.AddTasselliGoogleCalendars()
            .AddTasselliCalendarPublishing()
            .AddTasselliCalendarPublishing();
        if (missing != "tokens")
        {
            builder.Services.AddSingleton<ICalendarTokenSource>(
                new FakeTokens()
            );
        }
        if (missing != "authority")
        {
            builder.Services.AddSingleton<ICalendarConnectionAuthority>(
                new FakeAuthority()
            );
        }
        if (missing != "store")
        {
            builder.Services.AddSingleton<ICalendarPublicationStore>(
                new MemoryPublications()
            );
        }
        using IHost host = builder.Build();

        if (missing == "nothing")
        {
            await host.StartAsync();
            Assert.Single(host.Services.GetServices<ICalendarPublisher>());
            await host.StopAsync();
        }
        else
        {
            await Assert.ThrowsAsync<OptionsValidationException>(() =>
                host.StartAsync()
            );
        }
    }

    private static CalendarAccessToken Token(
        CalendarConnection connection,
        string value
    ) =>
        new(
            value,
            connection.Id,
            connection.DatabaseIndex,
            connection.Revision,
            connection.Provider,
            CalendarCapability.Publish
        );

    private static IEnumerable<(string Name, PublishedEvent Item)> Wrong()
    {
        PublishedEvent right = PublishingHost.Item("KEY-CANARY") with
        {
            Title = "TITLE-CANARY",
        };
        var day = CalendarTime.On(new(2027, 3, 1));
        yield return ("no key", right with { Key = "" });
        yield return ("long key", right with { Key = new string('k', 201) });
        yield return ("control in key", right with { Key = "CANARY\u0000" });
        yield return (
            "half a pair in key",
            right with
            {
                Key = "CANARY\uD83D",
            }
        );
        yield return ("other half", right with { Key = "CANARY\uDCC5" });
        yield return ("half before", right with { Key = "\uD83DCANARY" });
        yield return ("no title", right with { Title = null! });
        yield return ("empty title", right with { Title = " " });
        yield return (
            "long title",
            right with
            {
                Title = new string('t', 1025),
            }
        );
        yield return ("lines in title", right with { Title = "CANARY\n2" });
        yield return (
            "long location",
            right with
            {
                Location = new string('l', 1025),
            }
        );
        yield return (
            "lines in location",
            right with
            {
                Location = "CANARY\u20292",
            }
        );
        yield return (
            "long description",
            right with
            {
                Description = new string('d', 8193),
            }
        );
        yield return (
            "control in description",
            right with
            {
                Description = "CANARY\u0007",
            }
        );
        yield return (
            "unknown availability",
            right with
            {
                Availability = CalendarAvailability.Unknown,
            }
        );
        yield return (
            "undefined availability",
            right with
            {
                Availability = (CalendarAvailability)99,
            }
        );
        yield return (
            "backwards",
            right with
            {
                End = CalendarTime.At(Sample.From.AddTicks(-1)),
            }
        );
        yield return (
            "too long",
            right with
            {
                End = CalendarTime.At(Sample.From.AddDays(366).AddTicks(1)),
            }
        );
        yield return ("day and moment", right with { Start = day });
        yield return ("moment and day", right with { End = day });
        yield return ("empty day", right with { Start = day, End = day });
        yield return (
            "days too long",
            right with
            {
                Start = day,
                End = CalendarTime.On(new DateOnly(2027, 3, 1).AddDays(367)),
            }
        );
    }
}
