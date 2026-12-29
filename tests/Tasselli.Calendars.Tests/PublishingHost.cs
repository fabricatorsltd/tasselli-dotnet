using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Calendars;
using Tasselli.Calendars.Google;
using Tasselli.Calendars.MicrosoftGraph;

namespace Tasselli.Calendars.Tests;

/// <summary>The registered publisher of one provider over a server with a state.</summary>
internal sealed class PublishingHost : IDisposable
{
    public const string Account = "account-canary";

    private readonly ServiceProvider _services;
    private readonly CalendarHttp _http;

    public FakeAuthority Authority { get; } =
        new() { Capabilities = CalendarCapability.Publish };

    public FakeTokens Tokens { get; } =
        new() { Covers = CalendarCapability.Publish };

    public MemoryPublications Store { get; } = new();

    public PublishingServer Server { get; }

    public ICalendarPublisher Publisher { get; }

    public PublishingHost(CalendarProvider provider, TimeProvider? clock = null)
    {
        Server =
            provider == CalendarProvider.Google
                ? new GooglePublishingServer()
                : new GraphPublishingServer();
        Authority.Provider = provider;
        Authority.Answer = connection =>
            connection! with
            {
                AccountId = Account,
            };
        clock ??= TimeProvider.System;
        _http = new CalendarHttp(Server, clock);
        _services = new ServiceCollection()
            .AddSingleton(clock)
            .AddTasselliGraphCalendars()
            .AddTasselliGoogleCalendars()
            .AddTasselliCalendarPublishing()
            .AddSingleton(_http)
            .AddSingleton<ICalendarConnectionAuthority>(Authority)
            .AddSingleton<ICalendarTokenSource>(Tokens)
            .AddSingleton<ICalendarPublicationStore>(Store)
            .BuildServiceProvider(validateScopes: true);
        Publisher = _services.GetRequiredService<ICalendarPublisher>();
    }

    public static PublishedEvent Item(string key = "key") =>
        new(
            key,
            "Title",
            CalendarTime.At(Sample.From),
            CalendarTime.At(Sample.From.AddHours(1))
        );

    public Task<string> CreateAsync(
        string name = "Shifts",
        CancellationToken cancellationToken = default
    ) =>
        Publisher.CreateCalendarAsync(
            Sample.Connection,
            null,
            name,
            cancellationToken
        );

    public Task DeleteAsync() =>
        Publisher.DeleteCalendarAsync(Sample.Connection, null);

    public Task PutAsync(PublishedEvent item) =>
        Publisher.PutAsync(Sample.Connection, null, item);

    public Task RemoveAsync(string key = "key") =>
        Publisher.RemoveAsync(Sample.Connection, null, key);

    public static async Task<CalendarException> FailsAsync(
        CalendarFailure failure,
        Func<Task> call
    )
    {
        CalendarException error = await Assert.ThrowsAsync<CalendarException>(
            call
        );
        Assert.Equal(failure, error.Failure);
        Assert.DoesNotContain(
            "CANARY",
            error.ToString(),
            StringComparison.OrdinalIgnoreCase
        );
        return error;
    }

    public int Count(Func<PublishingCall, bool> match) =>
        Server.Calls.Count(match);

    public void Dispose()
    {
        _services.Dispose();
        _http.Dispose();
        Server.Dispose();
    }
}

/// <summary>The rules of ICalendarPublicationStore, for one connection.</summary>
internal sealed class MemoryPublications : ICalendarPublicationStore
{
    private readonly Lock _gate = new();
    private string? _account;
    private DateTimeOffset _at;

    public DateTimeOffset Now { get; set; } = Sample.From;

    public CalendarPublication? Row { get; private set; }

    public int Asked { get; private set; }

    // The consent ended.
    public bool IsEnded { get; set; }

    /// <summary>Runs before a reservation.</summary>
    public Action? Reserving { get; set; }

    /// <summary>Runs before a completion, which it can make fail.</summary>
    public Action? Completing { get; set; }

    /// <summary>What a store with a wrong row gives.</summary>
    public void Plant(string calendarId)
    {
        _account = PublishingHost.Account;
        Row = new(Sample.Connection, null, Guid.NewGuid(), calendarId);
    }

    /// <summary>An erasure.</summary>
    public void Clear() => Row = null;

    public Task<CalendarPublication?> FindAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            Asked++;
            return IsEnded || Row is not null && _account != accountId
                ? throw new CalendarException(
                    CalendarFailure.AuthenticationRequired
                )
                : Task.FromResult(Row);
        }
    }

    public Task<CalendarPublication?> TryReserveAsync(
        string connectionId,
        short? databaseIndex,
        string accountId,
        Guid? replaces,
        CancellationToken cancellationToken
    )
    {
        Reserving?.Invoke();
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            bool free =
                !IsEnded
                && (
                    Row is null
                    || _account != accountId
                    || (
                        Row.CalendarId is null
                            ? _at <= Now - CalendarPublication.ReservedFor
                            : Row.Version == replaces
                    )
                );
            if (!free)
            {
                return Task.FromResult<CalendarPublication?>(null);
            }
            _account = accountId;
            _at = Now;
            Row = new(connectionId, databaseIndex, Guid.NewGuid(), null);
            return Task.FromResult<CalendarPublication?>(Row);
        }
    }

    public Task<bool> TryCompleteAsync(
        CalendarPublication reservation,
        string calendarId,
        CancellationToken cancellationToken
    )
    {
        Completing?.Invoke();
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (Row != reservation)
            {
                return Task.FromResult(false);
            }
            Row = reservation with
            {
                Version = Guid.NewGuid(),
                CalendarId = calendarId,
            };
            return Task.FromResult(true);
        }
    }

    public Task<bool> TryRemoveAsync(
        CalendarPublication publication,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        lock (_gate)
        {
            if (Row?.Version != publication.Version)
            {
                return Task.FromResult(false);
            }
            Row = null;
            return Task.FromResult(true);
        }
    }
}
