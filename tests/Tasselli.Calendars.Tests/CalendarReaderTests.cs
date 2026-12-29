using System.Collections.Concurrent;
using System.Collections.Immutable;
using System.Diagnostics.Metrics;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Calendars;
using Tasselli.Calendars.MicrosoftGraph;
using Tasselli.Integrations.Tests;

namespace Tasselli.Calendars.Tests;

public sealed class CalendarReaderTests
{
    private readonly FakeAuthority _authority = new();
    private readonly FakeTokens _tokens = new();
    private readonly FakeProvider _provider = new();

    private ConnectedCalendarReader Reader =>
        new(_authority, [_provider], TimeProvider.System, _tokens);

    [Theory]
    [InlineData("no connection")]
    [InlineData("long connection")]
    [InlineData("control in connection")]
    [InlineData("no calendar")]
    [InlineData("long calendar")]
    [InlineData("every calendar")]
    [InlineData("empty window")]
    [InlineData("long window")]
    [InlineData("no events")]
    [InlineData("too many events")]
    public async Task AnInvalidRequestReachesNothing(string wrong)
    {
        _authority.Failure = new InvalidOperationException("asked");
        CalendarReadRequest valid = Sample.Request();
        CalendarReadRequest request = wrong switch
        {
            "no connection" => valid with { ConnectionId = "" },
            "long connection" => valid with
            {
                ConnectionId = new string('a', 201),
            },
            "control in connection" => valid with { ConnectionId = "a\nb" },
            "no calendar" => Sample.Request(""),
            "long calendar" => Sample.Request(new string('a', 1025)),
            "every calendar" => Sample.Request(
                CalendarConnection.EveryCalendar
            ),
            "empty window" => valid with { To = Sample.From },
            "long window" => valid with
            {
                To = Sample.From.AddDays(366).AddTicks(1),
            },
            "no events" => valid with { MaximumEvents = 0 },
            _ => valid with
            {
                MaximumEvents = CalendarReadRequest.EventLimit + 1,
            },
        };

        await Assert.ThrowsAsync<ArgumentException>(() =>
            Reader.ReadAsync(request)
        );

        Assert.Equal(0, _tokens.Asked);
    }

    [Fact]
    public async Task TheLongestWindowIsRead()
    {
        CalendarWindow window = await Reader.ReadAsync(
            Sample.Request() with
            {
                To = Sample.From.AddDays(366),
            }
        );

        Assert.True(window.IsComplete);
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("unset")]
    [InlineData("another")]
    [InlineData("other case")]
    public async Task ACalendarThatIsNotListedIsDeniedBeforeAToken(
        string listed
    )
    {
        _authority.Readable = listed switch
        {
            "empty" => [],
            "unset" => default,
            "another" => ["another"],
            _ => [Sample.Calendar.ToUpperInvariant()],
        };

        await FailsAsync(CalendarFailure.AccessDenied);

        Assert.Equal(0, _tokens.Asked);
        Assert.Equal(0, _provider.Calls);
    }

    [Fact]
    public async Task AListedCalendarIsRead()
    {
        _authority.Readable = [Sample.Calendar];

        await Reader.ReadAsync(Sample.Request());

        Assert.Equal(1, _provider.Calls);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("connection")]
    [InlineData("database")]
    [InlineData("capability")]
    public async Task AnAuthorityThatDoesNotAnswerForTheCallDenies(string wrong)
    {
        _authority.Answer = connection =>
            wrong switch
            {
                "none" => null,
                "connection" => connection! with { Id = "Connection" },
                "database" => connection! with { DatabaseIndex = 2 },
                _ => connection! with
                {
                    Capabilities = CalendarCapability.ListCalendars,
                },
            };

        await FailsAsync(CalendarFailure.AccessDenied);

        Assert.Equal(0, _tokens.Asked);
    }

    [Fact]
    public async Task ReadingDoesNotAllowListing()
    {
        _authority.Capabilities = CalendarCapability.Read;

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                Reader.ListCalendarsAsync(Sample.Connection, null)
        );

        Assert.Equal(CalendarFailure.AccessDenied, error.Failure);
        Assert.Equal(0, _tokens.Asked);
    }

    [Fact]
    public async Task AnErrorOfTheHostIsUnavailableAndCarriesNothing()
    {
        _authority.Failure = new InvalidOperationException("SECRET-CANARY");

        CalendarException error = await FailsAsync(CalendarFailure.Unavailable);

        Assert.DoesNotContain(
            "CANARY",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task AnErrorOfTheTokenSourceIsUnavailableAndCarriesNothing()
    {
        _tokens.Make = (_, _) =>
            throw new InvalidOperationException("SECRET-CANARY");

        CalendarException error = await FailsAsync(CalendarFailure.Unavailable);

        Assert.DoesNotContain(
            "CANARY",
            error.ToString(),
            StringComparison.Ordinal
        );
    }

    [Fact]
    public async Task WithoutATokenSourceThePersonHasToConnect()
    {
        var reader = new ConnectedCalendarReader(
            _authority,
            [_provider],
            TimeProvider.System
        );

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                reader.ReadAsync(Sample.Request())
        );

        Assert.Equal(CalendarFailure.AuthenticationRequired, error.Failure);
    }

    [Theory]
    [InlineData("connection")]
    [InlineData("database")]
    [InlineData("revision")]
    [InlineData("provider")]
    public async Task ATokenOfSomethingElseIsNotUsed(string wrong)
    {
        _tokens.Make = (connection, _) =>
            new(
                "token",
                wrong == "connection" ? "other" : connection.Id,
                wrong == "database" ? (short)2 : connection.DatabaseIndex,
                wrong == "revision"
                    ? connection.Revision - 1
                    : connection.Revision,
                wrong == "provider"
                    ? CalendarProvider.Google
                    : connection.Provider,
                CalendarCapability.Read
            );

        await FailsAsync(CalendarFailure.InvalidConfiguration);

        Assert.Equal(0, _provider.Calls);
    }

    [Fact]
    public async Task AConsentWithoutTheCapabilityIsNotUsed()
    {
        _tokens.Covers = CalendarCapability.ListCalendars;

        await FailsAsync(CalendarFailure.AuthenticationRequired);

        Assert.Equal(0, _provider.Calls);
    }

    [Fact]
    public async Task ARefusedTokenIsReplacedOnce()
    {
        _provider.Refusals = 1;

        await Reader.ReadAsync(Sample.Request());

        Assert.Equal(["token-canary-1"], _tokens.Invalidated);
        Assert.Equal(2, _provider.Calls);
    }

    [Fact]
    public async Task TheSecondRefusalEnds()
    {
        _provider.Refusals = int.MaxValue;

        await FailsAsync(CalendarFailure.AuthenticationRequired);

        Assert.Equal(2, _provider.Calls);
        Assert.Equal(2, _tokens.Invalidated.Count);
    }

    [Fact]
    public async Task TheTimeLimitIsUnavailable()
    {
        var clock = new StepClock();
        _provider.Waits = true;
        var reader = new ConnectedCalendarReader(
            _authority,
            [_provider],
            clock,
            _tokens
        );

        Task<CalendarWindow> reading = reader.ReadAsync(Sample.Request());
        await _provider.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        clock.Advance(reader.Limit);

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                reading
        );
        Assert.Equal(CalendarFailure.Unavailable, error.Failure);
    }

    [Fact]
    public async Task ACancellationOfTheCallerStaysOne()
    {
        using var source = new CancellationTokenSource();
        _provider.Waits = true;

        Task<CalendarWindow> reading = Reader.ReadAsync(
            Sample.Request(),
            source.Token
        );
        await _provider.Entered.Task.WaitAsync(TimeSpan.FromSeconds(30));
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reading);
    }

    [Fact]
    public async Task WhatTheProviderReturnsIsCleanedAndCheckedAgain()
    {
        var at = CalendarTime.At(Sample.From.AddDays(2));
        var day = CalendarTime.On(new(2027, 3, 2));
        _provider.Events =
        [
            Sample.Event("a") with
            {
                Title = "old",
            },
            Sample.Event("a") with
            {
                Title = "a\u202Eb\u0007c\r\nd",
                Location = new string('x', 1023) + "\U0001F4C5",
            },
            Sample.Event("\u0001bad"),
            Sample.Event("backwards", at, CalendarTime.At(Sample.From)),
            Sample.Event("mixed", day, at),
            Sample.Event("version") with
            {
                Version = "",
            },
        ];

        CalendarWindow window = await Reader.ReadAsync(Sample.Request());

        CalendarEvent only = Assert.Single(window.Events);
        Assert.Equal("abc  d", only.Title);
        Assert.Equal(1023, only.Location!.Length);
        Assert.Equal(4, window.Unreadable);
        Assert.False(window.IsComplete);
    }

    [Fact]
    public async Task OnlyWhatOverlapsTheWindowStays()
    {
        static CalendarTime At(DateTimeOffset value) => CalendarTime.At(value);
        static CalendarTime On(int month, int day) =>
            CalendarTime.On(new(2027, month, day));
        _provider.Events =
        [
            Sample.Event(
                "ends-at-from",
                At(Sample.From.AddHours(-1)),
                At(Sample.From)
            ),
            Sample.Event(
                "starts-at-to",
                At(Sample.To),
                At(Sample.To.AddHours(1))
            ),
            Sample.Event("empty-at-from", At(Sample.From), At(Sample.From)),
            Sample.Event("inside", At(Sample.From), At(Sample.To)),
            Sample.Event("first-day", On(3, 1), On(3, 2)),
            Sample.Event("last-day", On(3, 30), On(3, 31)),
            Sample.Event("across", On(2, 20), On(3, 2)),
            Sample.Event("no-end", On(3, 1), On(3, 1)),
            Sample.Event("day-before", On(2, 28), On(3, 1)),
            Sample.Event("day-after", On(3, 31), On(4, 1)),
        ];

        CalendarWindow window = await Reader.ReadAsync(Sample.Request());

        Assert.Equal(
            [
                "across",
                "empty-at-from",
                "first-day",
                "inside",
                "last-day",
                "no-end",
            ],
            window.Events.Select(item => item.Id).Order(StringComparer.Ordinal)
        );
        Assert.Equal(0, window.Unreadable);
        Assert.True(window.IsComplete);
    }

    [Fact]
    public async Task TheEventLimitLeavesTheWindowIncomplete()
    {
        _provider.Events = [Sample.Event("a"), Sample.Event("b")];

        CalendarWindow window = await Reader.ReadAsync(
            Sample.Request() with
            {
                MaximumEvents = 1,
            }
        );

        Assert.Single(window.Events);
        Assert.False(window.IsComplete);
    }

    [Fact]
    public async Task ACalendarWithAControlCharacterIsNotListed()
    {
        _provider.Calendars =
        [
            new(CalendarConnection.EveryCalendar, "all", false, false),
            new("a", "o\u2066ne", true, true),
        ];

        ImmutableArray<CalendarInfo> calendars =
            await Reader.ListCalendarsAsync(Sample.Connection, null);

        Assert.Equal("one", Assert.Single(calendars).Name);
    }

    [Fact]
    public void NothingPrivatePrints()
    {
        object[] values =
        [
            new CalendarAccessToken(
                "CANARY",
                "CANARY",
                null,
                1,
                CalendarProvider.Google,
                CalendarCapability.Read
            ),
            new CalendarProviderRequest("CANARY", Sample.From, Sample.To, 1),
            new CalendarProviderWindow([Sample.Event("CANARY")], true, 0),
            new CalendarWindow([Sample.Event("CANARY")], true, 0),
            new CalendarInfo("CANARY", "CANARY", true, true),
            new CalendarReadRequest(
                "CANARY",
                null,
                "CANARY",
                Sample.From,
                Sample.To
            ),
            new CalendarConnection(
                "CANARY",
                1,
                CalendarProvider.Google,
                CalendarCapability.Read
            )
            {
                AccountId = "CANARY",
                ReadableCalendars = ["CANARY"],
            },
            Sample.Event("CANARY") with
            {
                SeriesId = "CANARY",
                Title = "CANARY",
                Location = "CANARY",
            },
            new PublishedEvent(
                "CANARY",
                "CANARY",
                CalendarTime.At(Sample.From),
                CalendarTime.At(Sample.To)
            )
            {
                Description = "CANARY",
                Location = "CANARY",
            },
            new CalendarPublication("CANARY", null, Guid.Empty, "CANARY"),
        ];

        Assert.All(values, value =>
            Assert.DoesNotContain(
                "CANARY",
                value.ToString()!,
                StringComparison.Ordinal
            )
        );
    }

    // Other tests count at the same time, so the values are not compared.
    [Fact]
    public async Task TheMetricsNameTheProviderAndTheFailureAlone()
    {
        ConcurrentQueue<(string Name, string Tag, string? Value)> seen = [];
        using var listener = new MeterListener();
        listener.InstrumentPublished = (instrument, listening) =>
        {
            if (instrument.Meter.Name == "Tasselli.Calendars")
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
        _provider.Events = [Sample.Event("a")];

        await Reader.ReadAsync(Sample.Request());
        _authority.Readable = [];
        await FailsAsync(CalendarFailure.AccessDenied);

        Assert.Superset(
            new HashSet<string>
            {
                "tasselli.calendars.calls",
                "tasselli.calendars.events",
                "tasselli.calendars.failures",
            },
            seen.Select(item => item.Name).ToHashSet()
        );
        Assert.All(seen, item =>
            Assert.True(
                item.Tag == "provider"
                    && Enum.TryParse<CalendarProvider>(item.Value, out _)
                    || item.Tag == "failure"
                        && Enum.TryParse<CalendarFailure>(item.Value, out _)
                    || item.Tag is "provider" or "outcome"
                        && item.Name
                            is not (
                                "tasselli.calendars.calls"
                                or "tasselli.calendars.events"
                                or "tasselli.calendars.failures"
                            )
            )
        );
    }

    [Fact]
    public async Task AProviderWithoutItsPackageIsAMistakeOfTheHost()
    {
        _authority.Provider = CalendarProvider.Google;

        await FailsAsync(CalendarFailure.InvalidConfiguration);
        Assert.Equal(0, _tokens.Asked);
    }

    [Fact]
    public async Task RegisteringTwiceGivesOneReaderEach()
    {
        var services = new ServiceCollection();
        services.AddTasselliGraphCalendars().AddTasselliGraphCalendars();
        services.AddSingleton<ICalendarConnectionAuthority>(_authority);
        await using ServiceProvider provider = services.BuildServiceProvider();

        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                provider
                    .GetRequiredService<ICalendarReader>()
                    .ReadAsync(Sample.Request())
        );

        Assert.Equal(CalendarFailure.AuthenticationRequired, error.Failure);
    }

    private async Task<CalendarException> FailsAsync(CalendarFailure failure)
    {
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            () =>
                Reader.ReadAsync(Sample.Request())
        );
        Assert.Equal(failure, error.Failure);
        return error;
    }

    private sealed class FakeProvider : ICalendarProviderReader
    {
        public CalendarProvider Provider => CalendarProvider.MicrosoftGraph;

        public int Calls { get; private set; }

        public int Refusals { get; set; }

        public bool Waits { get; set; }

        public TaskCompletionSource Entered { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public ImmutableArray<CalendarEvent> Events { get; set; } = [];

        public ImmutableArray<CalendarInfo> Calendars { get; set; } = [];

        public Task<ImmutableArray<CalendarInfo>> ListCalendarsAsync(
            CalendarAccessToken token,
            CancellationToken cancellationToken
        ) => Task.FromResult(Calendars);

        public async Task<CalendarProviderWindow> ReadAsync(
            CalendarAccessToken token,
            CalendarProviderRequest request,
            CancellationToken cancellationToken
        )
        {
            Calls++;
            if (Calls <= Refusals)
            {
                throw new CalendarException(
                    CalendarFailure.AuthenticationRequired,
                    statusCode: 401
                );
            }
            if (Waits)
            {
                Entered.SetResult();
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            return new(Events, true, 0);
        }
    }
}
