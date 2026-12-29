using Tasselli.Application.Calendars;

namespace Tasselli.Calendars;

/// <summary>
/// Checks what the host gives and takes the id of the calendar from the store
/// alone, for the account whose token is used. The writer of the provider does
/// the rest.
/// </summary>
internal sealed class ConnectedCalendarPublisher(
    ICalendarConnectionAuthority authority,
    IEnumerable<ICalendarProviderWriter> writers,
    ICalendarPublicationStore store,
    TimeProvider clock,
    ICalendarTokenSource? tokens = null
) : ICalendarPublisher
{
    private const int MaximumCalendarNameLength = 200;
    private const int MaximumKeyLength = 200;
    private const int MaximumDescriptionLength = 8192;
    private const int MaximumDays = 366;

    private readonly CalendarCalls<ICalendarProviderWriter> _calls = new(
        authority,
        writers,
        clock,
        tokens
    );

    public TimeSpan Limit => _calls.Limit;

    /// <summary>
    /// How long storing or undoing a new calendar may take. It does not end
    /// with the caller or with Limit, and both together stay well below
    /// CalendarPublication.ReservedFor.
    /// </summary>
    public static TimeSpan FinishLimit { get; } = TimeSpan.FromSeconds(10);

    public Task<string> CreateCalendarAsync(
        string connectionId,
        short? databaseIndex,
        string name,
        CancellationToken cancellationToken = default
    )
    {
        RequireText(name, MaximumCalendarNameLength, nameof(name));
        return RunAsync(
            connectionId,
            databaseIndex,
            CreateAsync,
            cancellationToken
        );

        async Task<string> CreateAsync(
            CalendarCall<ICalendarProviderWriter> call,
            CancellationToken limit
        )
        {
            CalendarPublication? known = await FindAsync(call, limit);
            Guid? replaces = null;
            if (known?.CalendarId is { } calendar)
            {
                if (
                    await call.AskAsync(
                        (writer, token, cancellation) =>
                            writer.HasCalendarAsync(
                                token,
                                calendar,
                                cancellation
                            ),
                        limit
                    )
                )
                {
                    return calendar;
                }
                replaces = known.Version;
            }
            if (await ReserveAsync(call, replaces, limit) is { } reservation)
            {
                return await MakeAsync(call, reservation, name, limit);
            }
            return await FindAsync(call, limit) switch
            {
                // Another caller was faster.
                { CalendarId: { } made } other when other.Version != replaces =>
                    made,
                _ => throw new CalendarException(CalendarFailure.Conflict),
            };
        }
    }

    public Task DeleteCalendarAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    )
    {
        return RunAsync(
            connectionId,
            databaseIndex,
            DeleteAsync,
            cancellationToken
        );

        async Task<bool> DeleteAsync(
            CalendarCall<ICalendarProviderWriter> call,
            CancellationToken limit
        )
        {
            CalendarPublication? known = await FindAsync(call, limit);
            if (known is null)
            {
                return true;
            }
            if (known.CalendarId is { } calendar)
            {
                await DeleteAtProviderAsync(call, calendar, limit);
            }
            else
            {
                // Only a reservation that expired is given to another caller.
                known = await ReserveAsync(call, null, limit)
                    ?? throw new CalendarException(CalendarFailure.Conflict);
            }
            if (
                !await store.TryRemoveAsync(known, limit)
                && await HasAnotherAsync(call, limit)
            )
            {
                // Somebody creates another one at the same time.
                throw new CalendarException(CalendarFailure.Conflict);
            }
            return true;
        }
    }

    public Task PutAsync(
        string connectionId,
        short? databaseIndex,
        PublishedEvent item,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(item);
        Require(item);
        return RunAsync(
            connectionId,
            databaseIndex,
            WriteAsync,
            cancellationToken
        );

        async Task<bool> WriteAsync(
            CalendarCall<ICalendarProviderWriter> call,
            CancellationToken limit
        )
        {
            // One that is being created answers the same, so that the host
            // always has a next step: creating it.
            string calendar = (await FindAsync(call, limit))?.CalendarId
                ?? throw new CalendarException(
                    CalendarFailure.CalendarNotFound
                );
            PublishedEvent named = item with
            {
                Key = CalendarEventKey.Of(calendar, item.Key),
            };
            return await call.AskAsync(
                async (writer, token, cancellation) =>
                {
                    await writer.PutAsync(token, calendar, named, cancellation);
                    return true;
                },
                limit
            );
        }
    }

    public Task RemoveAsync(
        string connectionId,
        short? databaseIndex,
        string key,
        CancellationToken cancellationToken = default
    )
    {
        RequireText(key, MaximumKeyLength, nameof(key));
        return RunAsync(
            connectionId,
            databaseIndex,
            TakeAwayAsync,
            cancellationToken
        );

        async Task<bool> TakeAwayAsync(
            CalendarCall<ICalendarProviderWriter> call,
            CancellationToken limit
        ) =>
            (await FindAsync(call, limit))?.CalendarId is not { } calendar
            || await call.AskAsync(
                async (writer, token, cancellation) =>
                {
                    await writer.RemoveAsync(
                        token,
                        calendar,
                        CalendarEventKey.Of(calendar, key),
                        cancellation
                    );
                    return true;
                },
                limit
            );
    }

    public override string ToString() => "[calendar publisher]";

    private static void Require(PublishedEvent item)
    {
        const string name = nameof(item);
        RequireText(item.Key, MaximumKeyLength, name);
        RequireText(item.Title, CalendarText.MaximumTextLength, name);
        bool isValid =
            IsText(item.Location, CalendarText.MaximumTextLength, lines: false)
            && IsText(item.Description, MaximumDescriptionLength, lines: true)
            && item.Availability != CalendarAvailability.Unknown
            && Enum.IsDefined(item.Availability)
            && item.Start.IsDate == item.End.IsDate
            && (
                item.Start.IsDate
                    ? item.End.Date.DayNumber - item.Start.Date.DayNumber
                        is >= 1
                            and <= MaximumDays
                    : item.End.Instant >= item.Start.Instant
                        && item.End.Instant - item.Start.Instant
                            <= TimeSpan.FromDays(MaximumDays)
            );
        if (!isValid)
        {
            throw new ArgumentException("Invalid published event.", name);
        }
    }

    private static void RequireText(string? value, int maximum, string name)
    {
        if (
            string.IsNullOrWhiteSpace(value)
            || !IsText(value, maximum, lines: false)
        )
        {
            throw new ArgumentException("Invalid calendar text.", name);
        }
    }

    // Half a surrogate pair is no text: two keys with one would become equal
    // in UTF-8.
    private static bool IsText(string? value, int maximum, bool lines)
    {
        if (value is null)
        {
            return true;
        }
        if (value.Length > maximum)
        {
            return false;
        }
        for (int at = 0; at < value.Length; at++)
        {
            char character = value[at];
            if (char.IsHighSurrogate(character))
            {
                if (++at == value.Length || !char.IsLowSurrogate(value[at]))
                {
                    return false;
                }
            }
            else if (
                char.IsLowSurrogate(character)
                || (
                    character is '\r' or '\n' or '\t' or '\u2028' or '\u2029'
                        ? !lines
                        : char.IsControl(character)
                )
            )
            {
                return false;
            }
        }
        return true;
    }

    private static string Account(CalendarConnection connection) =>
        connection.AccountId is { Length: > 0 } account
            ? account
            : throw new CalendarException(CalendarFailure.InvalidConfiguration);

    private static Task<bool> DeleteAtProviderAsync(
        CalendarCall<ICalendarProviderWriter> call,
        string calendar,
        CancellationToken limit
    ) =>
        call.AskAsync(
            async (writer, token, cancellation) =>
            {
                await writer.DeleteCalendarAsync(token, calendar, cancellation);
                return true;
            },
            limit
        );

    // Asked after the entry was not there to remove. Without a consent it went
    // away with the person.
    private async Task<bool> HasAnotherAsync(
        CalendarCall<ICalendarProviderWriter> call,
        CancellationToken limit
    )
    {
        try
        {
            return await FindAsync(call, limit) is not null;
        }
        catch (CalendarException error)
            when (error.Failure == CalendarFailure.AuthenticationRequired)
        {
            return false;
        }
    }

    // The token comes first: a consent without Publish asks nothing of the
    // store.
    private Task<T> RunAsync<T>(
        string connectionId,
        short? databaseIndex,
        Func<
            CalendarCall<ICalendarProviderWriter>,
            CancellationToken,
            Task<T>
        > call,
        CancellationToken cancellationToken
    )
    {
        CalendarText.RequireConnectionId(connectionId);
        return _calls.RunAsync(
            connectionId,
            databaseIndex,
            CalendarCapability.Publish,
            connection => Account(connection),
            async (known, limit) =>
            {
                await known.AuthorizeAsync(limit);
                return await call(known, limit);
            },
            cancellationToken
        );
    }

    private Task<CalendarPublication?> FindAsync(
        CalendarCall<ICalendarProviderWriter> call,
        CancellationToken limit
    ) =>
        store.FindAsync(
            call.Connection.Id,
            call.Connection.DatabaseIndex,
            Account(call.Connection),
            limit
        );

    private Task<CalendarPublication?> ReserveAsync(
        CalendarCall<ICalendarProviderWriter> call,
        Guid? replaces,
        CancellationToken limit
    ) =>
        store.TryReserveAsync(
            call.Connection.Id,
            call.Connection.DatabaseIndex,
            Account(call.Connection),
            replaces,
            limit
        );

    private async Task<string> MakeAsync(
        CalendarCall<ICalendarProviderWriter> call,
        CalendarPublication reservation,
        string name,
        CancellationToken limit
    )
    {
        // While it is not known whether the provider made a calendar, the
        // reservation stays until it expires.
        bool mayExist = false;
        string calendar;
        try
        {
            calendar = await call.AskAsync(
                async (writer, token, cancellation) =>
                {
                    mayExist = true;
                    try
                    {
                        return await writer.CreateCalendarAsync(
                            token,
                            name,
                            cancellation
                        );
                    }
                    catch (CalendarException error)
                        when (error.StatusCode is >= 400 and < 500 and not 408)
                    {
                        mayExist = false;
                        throw;
                    }
                },
                limit
            );
        }
        catch (Exception) when (!mayExist)
        {
            await TryAsync(finish => store.TryRemoveAsync(reservation, finish));
            throw;
        }
        bool isKept;
        try
        {
            using var finish = new CancellationTokenSource(FinishLimit, clock);
            isKept = await store.TryCompleteAsync(
                reservation,
                calendar,
                finish.Token
            );
        }
        catch (Exception)
        {
            // It may be stored all the same. The next creation then finds the
            // calendar gone and replaces it.
            if (await UndoAsync())
            {
                await TryAsync(finish =>
                    store.TryRemoveAsync(reservation, finish)
                );
            }
            throw;
        }
        if (!isKept)
        {
            await UndoAsync();
            throw new CalendarException(CalendarFailure.Conflict);
        }
        return calendar;

        Task<bool> UndoAsync() =>
            TryAsync(finish => DeleteAtProviderAsync(call, calendar, finish));
    }

    // Tidies up after a failure, which is the one the caller hears about.
    private async Task<bool> TryAsync(Func<CancellationToken, Task<bool>> tidy)
    {
        try
        {
            using var finish = new CancellationTokenSource(FinishLimit, clock);
            return await tidy(finish.Token);
        }
        catch (Exception)
        {
            return false;
        }
    }
}
