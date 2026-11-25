namespace Fabricators.Kernel.Common.Pagination;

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
