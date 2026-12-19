using Tasselli.Application.Scoping;

namespace Tasselli.Application.Search;

// The published options of one request, shared by the route and the service.
internal interface ISearchOptionsSnapshot
{
    SearchOptions Current { get; }
}

// The search a route calls with the snapshot it already read and the
// TimeProvider timestamp of the request's start, from which both
// AuthorizationTimeout and Deadline are counted.
internal interface ISearchWithOptions
{
    Task<SearchAnswer> SearchAsync(
        SearchOptions options,
        long requestStarted,
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        CancellationToken cancellationToken
    );
}

// The counter the service and a route refusal both add to: one name and one
// description wherever it is created.
internal static class SearchInstruments
{
    public const string Requests = "tasselli.search.requests";

    public const string RequestsDescription =
        "Searches by outcome (success, refused, failed or cancelled) and error code.";
}
