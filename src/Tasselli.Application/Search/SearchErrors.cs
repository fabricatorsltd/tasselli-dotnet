using Tasselli.Kernel.Common;

namespace Tasselli.Application.Search;

/// <summary>Error codes of search.</summary>
public static class SearchErrors
{
    /// <summary>The query is blank, too short, too long or has control characters, the limit is out of range, or the body is malformed: 400.</summary>
    public const string InvalidInput = "Search.InvalidInput";

    /// <summary>No Tasselli session identity, a null scope or a null permission binding: 403.</summary>
    public const string Forbidden = "Search.Forbidden";

    /// <summary>The scope source, the binder, a permission check or the availability threw or timed out: 503.</summary>
    public const string Unavailable = SearchUnavailableError.DefaultCode;
}

/// <summary>
/// A search error with a stable code. UseTasselliExceptionHandler and
/// ToApiResult answer Search.InvalidInput with 400, Search.Forbidden with 403
/// and Search.Unavailable with 503.
/// </summary>
public sealed class SearchException : Exception, IClientErrorException
{
    public string Code { get; }

    public Error? ClientError =>
        Code switch
        {
            SearchErrors.InvalidInput => Error.Failure(
                Code,
                "The search request is not valid."
            ),
            SearchErrors.Forbidden => Error.Forbidden(
                Code,
                "Search is not available for this caller."
            ),
            SearchErrors.Unavailable => new SearchUnavailableError(),
            _ => null,
        };

    public SearchException(string code)
        : base("Search error " + code + ".") => Code = code;
}
