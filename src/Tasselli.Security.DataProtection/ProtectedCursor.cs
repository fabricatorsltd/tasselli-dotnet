using Tasselli.Kernel.Common;
using Tasselli.Kernel.Common.Pagination;

namespace Tasselli.Security.DataProtection;

/// <summary>The error codes of ProtectedCursor.</summary>
public static class ProtectedCursorErrors
{
    /// <summary>The cursor was issued for this query but has expired; the client starts again from the first page.</summary>
    public const string Expired = "Pagination.CursorExpired";
}

/// <summary>
/// Reads and writes the cursors of one request as opaque tokens. Create it per request with a binding that names the
/// caller, every filter and the order; leave the limit out, because it may change between pages.
/// </summary>
/// <param name="tokens">The protector of this kind of cursor.</param>
/// <param name="binding">Who the cursor belongs to and the query it continues.</param>
/// <param name="lifetime">How long a written cursor can be used.</param>
public sealed class ProtectedCursor<T>(
    OpaqueTokenProtector<T> tokens,
    OpaqueTokenBinding binding,
    TimeSpan lifetime
)
    where T : class
{
    /// <summary>
    /// Reads the position to continue after. It succeeds with a null position when the request has no cursor, which is
    /// the first page. An expired cursor fails with ProtectedCursorErrors.Expired and any other refused
    /// one with Pagination.InvalidRequest, so check the result before the position.
    /// </summary>
    public Result Read(CursorRequest request, out T? position)
    {
        ArgumentNullException.ThrowIfNull(request);
        position = null;
        if (request.After is null)
        {
            return Result.Success();
        }
        OpaqueTokenResult<T> read = tokens.Read(request.After, binding);
        position = read.Value;
        return read.Status switch
        {
            OpaqueTokenStatus.Valid => Result.Success(),
            OpaqueTokenStatus.Expired => Result.Failure(
                Error.Validation(
                    ProtectedCursorErrors.Expired,
                    "The cursor has expired. Start again from the first page."
                )
            ),
            _ => Result.Failure(
                Error.Validation(
                    PaginationParser.InvalidRequestCode,
                    "Pagination parameters are invalid, conflicting or unsupported."
                )
            ),
        };
    }

    /// <summary>Writes the cursor after a position; pass it as createCursor to CursorPage or ChangeFeedPage. The text differs on every call.</summary>
    public string Write(T position) =>
        tokens.Issue(position, binding, lifetime);
}
