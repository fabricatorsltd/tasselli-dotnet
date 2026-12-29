using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.MicrosoftGraph;

/// <summary>
/// Writes to one calendar of a Microsoft 365 account. The consent opens every
/// calendar, and Graph takes the id of an event of another one in any address.
/// So only an id that the given calendar just listed or made is written to, and
/// it is one that changes when a person moves the event. The key of an event is
/// in a property of its own that Outlook does not show.
/// </summary>
internal sealed class GraphCalendarWriter(CalendarHttp http)
    : ICalendarProviderWriter
{
    // Another name would leave every event written before without its key.
    private const string KeyProperty =
        "String {7a0f7c0e-5b1e-4d53-9d0c-3f6f0a6b8e21} Name tasselli-key";

    private const int MaximumPages = 100;

    public CalendarProvider Provider => CalendarProvider.MicrosoftGraph;

    public async Task<bool> HasCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    )
    {
        try
        {
            using JsonDocument _ = await http.GetAsync(
                new Uri(Calendar(calendarId) + "/events?$select=id&$top=1"),
                token,
                null,
                Meaning,
                cancellationToken
            );
            return true;
        }
        catch (CalendarException error) when (IsGone(error))
        {
            return false;
        }
    }

    public async Task<string> CreateCalendarAsync(
        CalendarAccessToken token,
        string name,
        CancellationToken cancellationToken
    )
    {
        using JsonDocument made = await http.ChangeAsync(
            HttpMethod.Post,
            new Uri(GraphCalendarApi.Root + "me/calendars"),
            token,
            null,
            new JsonObject { ["name"] = name },
            (status, code) =>
                (status, code) is (409, "ErrorFolderExists")
                    ? CalendarFailure.NameTaken
                    : Meaning(status, code),
            cancellationToken
        );
        return Id(made.RootElement);
    }

    public async Task DeleteCalendarAsync(
        CalendarAccessToken token,
        string calendarId,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await http.ApplyAsync(
                HttpMethod.Delete,
                new Uri(Calendar(calendarId)),
                token,
                null,
                null,
                Meaning,
                cancellationToken
            );
        }
        catch (CalendarException error) when (IsGone(error))
        {
            // Somebody deleted it before.
        }
    }

    public async Task PutAsync(
        CalendarAccessToken token,
        string calendarId,
        PublishedEvent item,
        CancellationToken cancellationToken
    )
    {
        string events = Calendar(calendarId) + "/events";
        for (bool again = false; ; again = true)
        {
            List<string> found = await FindAsync(
                events,
                item.Key,
                token,
                cancellationToken
            );
            if (found.Count == 0)
            {
                found = await CreateAsync(
                    events,
                    item,
                    token,
                    cancellationToken
                );
            }
            // Also a new event: the one that stays can be of another writer.
            try
            {
                await http.ApplyAsync(
                    HttpMethod.Patch,
                    Event(events, found[0]),
                    token,
                    null,
                    Change(item),
                    MeaningOfEvent,
                    cancellationToken
                );
            }
            catch (CalendarException error)
                when (IsGone(error) || error.Failure == CalendarFailure.Conflict
                )
            {
                if (!again)
                {
                    // Removed, or changed by another writer just now.
                    continue;
                }
                if (error.Failure == CalendarFailure.Conflict)
                {
                    // It is there, so its copies are not needed.
                    await DeleteCopiesAsync(found);
                    throw;
                }
                // Several writers can remove it twice, but the same answer can
                // mean a request that Graph never takes.
                List<string> left = await FindAsync(
                    events,
                    item.Key,
                    token,
                    cancellationToken
                );
                throw new CalendarException(
                    left.Contains(found[0])
                        ? CalendarFailure.Rejected
                        : CalendarFailure.Conflict,
                    statusCode: error.StatusCode
                );
            }
            await DeleteCopiesAsync(found);
            return;
        }

        async Task DeleteCopiesAsync(List<string> found)
        {
            foreach (string other in found.Skip(1))
            {
                // One that stays is taken away by the next call.
                await TryDeleteAsync(events, other, token, cancellationToken);
            }
        }
    }

    public async Task RemoveAsync(
        CalendarAccessToken token,
        string calendarId,
        string eventKey,
        CancellationToken cancellationToken
    )
    {
        string events = Calendar(calendarId) + "/events";
        for (bool again = false; ; again = true)
        {
            List<string> found;
            try
            {
                found = await FindAsync(
                    events,
                    eventKey,
                    token,
                    cancellationToken
                );
            }
            catch (CalendarException error) when (IsGone(error))
            {
                // The whole calendar is gone, and the event with it.
                return;
            }
            bool isSure = true;
            foreach (string id in found)
            {
                isSure &= await TryDeleteAsync(
                    events,
                    id,
                    token,
                    cancellationToken
                );
            }
            if (isSure)
            {
                return;
            }
            if (again)
            {
                throw new CalendarException(CalendarFailure.Rejected);
            }
            // Only the calendar can say whether the event is gone.
        }
    }

    // A calendar that is gone has this code. Another 404, such as one of a
    // mailbox that does not answer now, says nothing about it.
    private static CalendarFailure? Meaning(int status, string code) =>
        status != 404 ? null
        : code == "ErrorItemNotFound" ? CalendarFailure.CalendarNotFound
        : CalendarFailure.Unavailable;

    // An event that is gone answers 400.
    private static CalendarFailure? MeaningOfEvent(int status, string code) =>
        (status, code) is (400, "ErrorInvalidRequest")
            ? CalendarFailure.CalendarNotFound
            : Meaning(status, code);

    private static bool IsGone(CalendarException error) =>
        error.Failure == CalendarFailure.CalendarNotFound;

    // Every field we own: a PATCH leaves alone what it does not name.
    private static JsonObject Body(PublishedEvent item) =>
        new()
        {
            ["subject"] = item.Title,
            ["body"] = new JsonObject
            {
                ["contentType"] = "text",
                ["content"] = item.Description ?? string.Empty,
            },
            ["location"] = new JsonObject
            {
                ["displayName"] = item.Location ?? string.Empty,
            },
            ["start"] = Time(item.Start),
            ["end"] = Time(item.End),
            ["isAllDay"] = item.Start.IsDate,
            ["showAs"] = item.Availability switch
            {
                CalendarAvailability.Free => "free",
                CalendarAvailability.Tentative => "tentative",
                CalendarAvailability.OutOfOffice => "oof",
                CalendarAvailability.WorkingElsewhere => "workingElsewhere",
                _ => "busy",
            },
            ["sensitivity"] = item.IsPrivate ? "private" : "normal",
            ["isReminderOn"] = false,
        };

    // A person can have made a series of the event, and only a named null ends
    // it.
    private static JsonObject Change(PublishedEvent item)
    {
        JsonObject body = Body(item);
        body["recurrence"] = null;
        return body;
    }

    private static JsonObject Time(CalendarTime time) =>
        new()
        {
            // Graph wants the zone beside the time, and midnight for a day.
            ["dateTime"] = time.IsDate
                ? time.Date.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)
                    + "T00:00:00"
                : CalendarJson.Stamp(time.Instant, up: false).TrimEnd('Z'),
            ["timeZone"] = "UTC",
        };

    private static string Calendar(string id) =>
        GraphCalendarApi.IsPathId(id)
            ? GraphCalendarApi.Root + "me/calendars/" + Uri.EscapeDataString(id)
            : throw new CalendarException(CalendarFailure.InvalidConfiguration);

    private static Uri Event(string events, string id) =>
        new(events + "/" + Uri.EscapeDataString(id));

    private static string Id(JsonElement made) =>
        CalendarJson.Id(made) is { } id && GraphCalendarApi.IsPathId(id)
            ? id
            : throw new CalendarException(CalendarFailure.Rejected);

    // In a fixed order, so that two writers keep the same one of two events.
    private async Task<List<string>> FindAsync(
        string events,
        string key,
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        List<string> found = [];
        bool whole = await GraphCalendarApi.PagesAsync(
            http,
            new Uri(
                events
                    + "?$select=id&$top=100&$filter="
                    + Uri.EscapeDataString(
                        $"singleValueExtendedProperties/Any(ep: ep/id eq '{KeyProperty}' and ep/value eq '{key}')"
                    )
            ),
            token,
            null,
            Meaning,
            MaximumPages,
            entry =>
            {
                found.Add(Id(entry));
                return true;
            },
            cancellationToken
        );
        if (!whole)
        {
            throw new CalendarException(CalendarFailure.Rejected);
        }
        found.Sort(StringComparer.Ordinal);
        return found;
    }

    // The events of the key after one was created.
    private async Task<List<string>> CreateAsync(
        string events,
        PublishedEvent item,
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        // Graph refuses the id of an event that is there with another content,
        // but not always while that one is being created. So the calendar is
        // asked again, and of several events every writer keeps the same one.
        string transaction = new Guid(
            Convert.FromHexString(item.Key).AsSpan(0, 16)
        ).ToString();
        string made;
        try
        {
            made = await PostAsync(
                events,
                item,
                transaction,
                token,
                cancellationToken
            );
        }
        catch (CalendarException error)
            when (error.StatusCode == 400
                && error.Failure == CalendarFailure.Conflict
            )
        {
            // Another writer was first, or a person moved the event to another
            // calendar, where it is theirs.
            List<string> known = await FindAsync(
                events,
                item.Key,
                token,
                cancellationToken
            );
            if (known.Count > 0)
            {
                return known;
            }
            made = await PostAsync(
                events,
                item,
                null,
                token,
                cancellationToken
            );
        }
        List<string> found = await FindAsync(
            events,
            item.Key,
            token,
            cancellationToken
        );
        if (!found.Contains(made))
        {
            found.Add(made);
            found.Sort(StringComparer.Ordinal);
        }
        return found;
    }

    private async Task<string> PostAsync(
        string events,
        PublishedEvent item,
        string? transaction,
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        JsonObject body = Body(item);
        if (transaction is not null)
        {
            body["transactionId"] = transaction;
        }
        body["singleValueExtendedProperties"] = new JsonArray(
            new JsonObject { ["id"] = KeyProperty, ["value"] = item.Key }
        );
        using JsonDocument made = await http.ChangeAsync(
            HttpMethod.Post,
            new Uri(events),
            token,
            null,
            body,
            (status, code) =>
                (status, code) is (400, "ErrorDuplicateTransactionId")
                    ? CalendarFailure.Conflict
                    : Meaning(status, code),
            cancellationToken
        );
        return Id(made.RootElement);
    }

    // False when the event may be gone already, or was refused with the same
    // answer.
    private async Task<bool> TryDeleteAsync(
        string events,
        string id,
        CalendarAccessToken token,
        CancellationToken cancellationToken
    )
    {
        try
        {
            await http.ApplyAsync(
                HttpMethod.Delete,
                Event(events, id),
                token,
                null,
                null,
                MeaningOfEvent,
                cancellationToken
            );
            return true;
        }
        catch (CalendarException error) when (IsGone(error))
        {
            return false;
        }
    }
}
