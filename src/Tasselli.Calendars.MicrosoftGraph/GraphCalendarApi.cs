using System.Text.Json;
using Tasselli.Application.Calendars;

namespace Tasselli.Calendars.MicrosoftGraph;

/// <summary>The addresses and the pages that reading and writing share.</summary>
internal static class GraphCalendarApi
{
    public const string Root = "https://graph.microsoft.com/v1.0/";

    /// <summary>Ids of events that stay the same when an event moves.</summary>
    public const string ImmutableIds = "IdType=\"ImmutableId\"";

    /// <summary>
    /// The characters of a Graph id. Points are not among them, so no id can
    /// step out of its place in a path.
    /// </summary>
    public static bool IsPathId(string id) =>
        id.Length is > 0 and <= CalendarText.MaximumIdLength
        && id.All(character =>
            char.IsAsciiLetterOrDigit(character)
            || character is '-' or '_' or '=' or '+' or '/'
        );

    /// <summary>False when a bound ended the reading before the last page.</summary>
    public static async Task<bool> PagesAsync(
        CalendarHttp http,
        Uri first,
        CalendarAccessToken token,
        string? prefer,
        Func<int, string, CalendarFailure?>? meaning,
        int maximumPages,
        Func<JsonElement, bool> take,
        CancellationToken cancellationToken
    )
    {
        HashSet<string> seen = new(StringComparer.Ordinal)
        {
            first.AbsoluteUri,
        };
        Uri address = first;
        for (int page = 0; page < maximumPages; page++)
        {
            using JsonDocument answer = await http.GetAsync(
                address,
                token,
                prefer,
                meaning,
                cancellationToken
            );
            bool more = true;
            foreach (
                JsonElement entry in CalendarJson.Entries(
                    answer.RootElement,
                    "value"
                )
            )
            {
                // The page is read to its end: a later entry can cancel one.
                more &= take(entry);
            }
            // Only a link that is not there ends the list.
            if (
                !answer.RootElement.TryGetProperty(
                    "@odata.nextLink",
                    out JsonElement link
                )
            )
            {
                return true;
            }
            address = Next(first, link);
            if (!seen.Add(address.AbsoluteUri))
            {
                throw new CalendarException(CalendarFailure.Rejected);
            }
            if (!more)
            {
                return false;
            }
        }
        return false;
    }

    // Only the query of a link is used, on the address of the first request,
    // and only of a link that names that address.
    private static Uri Next(Uri first, JsonElement link) =>
        link.ValueKind == JsonValueKind.String
        && Uri.TryCreate(link.GetString(), UriKind.Absolute, out Uri? next)
        && next.Scheme == first.Scheme
        && next.Host == first.Host
        && next.Port == first.Port
        && next.UserInfo.Length == 0
        && next.Fragment.Length == 0
        && next.Query.Length > 1
        && Segments(next).SequenceEqual(Segments(first), StringComparer.Ordinal)
            ? new Uri(first.GetLeftPart(UriPartial.Path) + next.Query)
            : throw new CalendarException(CalendarFailure.Rejected);

    // Graph writes calendars('id') in its links for calendars/id.
    private static IEnumerable<string> Segments(Uri address)
    {
        foreach (string part in address.AbsolutePath.Split('/'))
        {
            string segment = Uri.UnescapeDataString(part);
            int key = segment.IndexOf("('", StringComparison.Ordinal);
            if (key > 0 && segment.EndsWith("')", StringComparison.Ordinal))
            {
                yield return segment[..key];
                yield return segment[
                    (key + 2)..Math.Max(key + 2, segment.Length - 2)
                ];
            }
            else
            {
                yield return segment;
            }
        }
    }
}
