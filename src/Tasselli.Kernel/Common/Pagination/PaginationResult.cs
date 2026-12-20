namespace Tasselli.Kernel.Common.Pagination;

public sealed class OffsetPage<T>
{
    public IReadOnlyList<T> Items { get; }
    public int Offset { get; }
    public int Limit { get; }
    public int? Page { get; }
    public bool HasMore { get; }
    public long? TotalCount { get; }
    public long? TotalPages =>
        TotalCount is { } total
            ? total / Limit + (total % Limit == 0 ? 0 : 1)
            : null;

    private OffsetPage(
        OffsetPaginationRequest request,
        IReadOnlyList<T> window,
        long? totalCount
    )
    {
        Items = PaginationWindow.Copy(window, request.Limit);
        Offset = request.Offset;
        Limit = request.Limit;
        Page = (request as PageRequest)?.Page;
        HasMore = window.Count > Limit;
        TotalCount = totalCount;
    }

    /// <summary>Pass at most WindowSize authorized, ordered rows, including one look-ahead row.</summary>
    public static OffsetPage<T> FromWindow(
        OffsetPaginationRequest request,
        IReadOnlyList<T> window,
        long? totalCount = null
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        PaginationWindow.Validate(request, window, totalCount);
        long end = (long)request.Offset + Math.Min(window.Count, request.Limit);
        if (totalCount is { } total)
        {
            bool beyondTotal = window.Count > 0 && end > total;
            bool windowHasMore = window.Count > request.Limit;
            bool totalHasMore = end < total;
            if (beyondTotal || windowHasMore != totalHasMore)
            {
                throw new ArgumentException(
                    "The window and total count are inconsistent.",
                    nameof(totalCount)
                );
            }
        }
        return new(request, window, totalCount);
    }
}

public sealed class CursorPage<T>
{
    public IReadOnlyList<T> Items { get; }
    public int Limit { get; }
    public string? NextCursor { get; }
    public bool HasMore => NextCursor is not null;
    public long? TotalCount { get; }

    private CursorPage(
        CursorRequest request,
        IReadOnlyList<T> window,
        string? nextCursor,
        long? totalCount
    )
    {
        Items = PaginationWindow.Copy(window, request.Limit);
        Limit = request.Limit;
        NextCursor = nextCursor;
        TotalCount = totalCount;
    }

    /// <summary>The cursor factory receives the last returned row, never the look-ahead row.</summary>
    public static CursorPage<T> FromWindow(
        CursorRequest request,
        IReadOnlyList<T> window,
        Func<T, string> createCursor,
        long? totalCount = null
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(createCursor);
        PaginationWindow.Validate(request, window, totalCount);
        string? next =
            window.Count > request.Limit
                ? createCursor(window[request.Limit - 1])
                : null;
        if (
            window.Count > request.Limit
            && (
                next is null
                || !PaginationParser.ValidCursor(
                    next,
                    request.MaximumCursorLength
                )
            )
        )
        {
            throw new ArgumentException(
                "The next cursor is invalid.",
                nameof(createCursor)
            );
        }
        return new(request, window, next, totalCount);
    }
}

/// <summary>
/// A change feed page: NextCursor is always present, HasMore says whether more rows were already waiting, and an
/// empty page still advances the position.
/// </summary>
public sealed class ChangeFeedPage<T>
{
    /// <summary>The returned rows, at most Limit.</summary>
    public IReadOnlyList<T> Items { get; }

    /// <summary>The requested limit.</summary>
    public int Limit { get; }

    /// <summary>The cursor to read the next page from; never null.</summary>
    public string NextCursor { get; }

    /// <summary>True when the window held a look-ahead row, so the next page can be read at once.</summary>
    public bool HasMore { get; }

    private ChangeFeedPage(
        CursorRequest request,
        IReadOnlyList<T> window,
        string nextCursor
    )
    {
        Items = PaginationWindow.Copy(window, request.Limit);
        Limit = request.Limit;
        NextCursor = nextCursor;
        HasMore = window.Count > request.Limit;
    }

    /// <summary>
    /// Builds the page from at most WindowSize ordered rows read up to the feed position of headCursor. A full window
    /// continues after the last returned row, never the look-ahead row; a shorter or empty window continues at
    /// headCursor.
    /// </summary>
    /// <param name="request">The cursor request.</param>
    /// <param name="window">The ordered rows, including one look-ahead row when more are waiting.</param>
    /// <param name="createCursor">Creates the cursor after a returned row.</param>
    /// <param name="headCursor">The cursor of the position the read covered, such as the feed head it was bounded by.</param>
    /// <returns>The page.</returns>
    public static ChangeFeedPage<T> FromWindow(
        CursorRequest request,
        IReadOnlyList<T> window,
        Func<T, string> createCursor,
        string headCursor
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(createCursor);
        ArgumentNullException.ThrowIfNull(headCursor);
        PaginationWindow.Validate(request, window, null);
        if (
            !PaginationParser.ValidCursor(
                headCursor,
                request.MaximumCursorLength
            )
        )
        {
            throw new ArgumentException(
                "The head cursor is invalid.",
                nameof(headCursor)
            );
        }
        string next =
            window.Count > request.Limit
                ? createCursor(window[request.Limit - 1])
                : headCursor;
        if (
            next is null
            || !PaginationParser.ValidCursor(next, request.MaximumCursorLength)
        )
        {
            throw new ArgumentException(
                "The next cursor is invalid.",
                nameof(createCursor)
            );
        }
        return new(request, window, next);
    }
}

internal static class PaginationWindow
{
    internal static void Validate<T>(
        PaginationRequest request,
        IReadOnlyList<T> window,
        long? totalCount
    )
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            window.Count,
            request.WindowSize,
            nameof(window)
        );
        if (totalCount < 0 || totalCount < window.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(totalCount));
        }
    }

    internal static IReadOnlyList<T> Copy<T>(
        IReadOnlyList<T> window,
        int limit
    ) => Array.AsReadOnly<T>([.. window.Take(limit)]);
}
