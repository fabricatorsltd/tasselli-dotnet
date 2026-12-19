using Tasselli.Application.Scoping;

namespace Tasselli.Application.Search;

// The published options of one request, shared by the route and the service.
internal interface ISearchOptionsSnapshot
{
    SearchOptions Current { get; }
}

// The search a route calls with the snapshot it already read and the part of
// AuthorizationTimeout it has not used.
internal interface ISearchWithOptions
{
    Task<SearchAnswer> SearchAsync(
        SearchOptions options,
        TimeSpan authorizationLeft,
        SearchCaller caller,
        WorkScope scope,
        string text,
        int limit,
        CancellationToken cancellationToken
    );
}
