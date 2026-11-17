namespace Fabricators.Kernel.Common.Pagination;

/// <summary>Untrusted parameters. Normalize before constructing a database query.</summary>
public sealed record PaginationInput(
    int? Page = null,
    int? PageSize = null,
    int? From = null,
    int? To = null,
    string? After = null,
    int? Limit = null
);

public abstract record PaginationRequest
{
    public PaginationMode Mode { get; }
    public int Limit { get; }
    public int WindowSize => Limit + 1;

    private protected PaginationRequest(PaginationMode mode, int limit)
    {
        Mode = mode;
        Limit = limit;
    }
}

public abstract record OffsetPaginationRequest : PaginationRequest
{
    public int Offset { get; }

    private protected OffsetPaginationRequest(
        PaginationMode mode,
        int offset,
        int limit
    )
        : base(mode, limit) => Offset = offset;
}

public sealed record PageRequest : OffsetPaginationRequest
{
    public int Page { get; }
    public int PageSize => Limit;

    internal PageRequest(int page, int offset, int limit)
        : base(PaginationMode.Page, offset, limit) => Page = page;
}

public sealed record RangeRequest : OffsetPaginationRequest
{
    public int From => Offset;
    public long To => (long)Offset + Limit;

    internal RangeRequest(int from, int limit)
        : base(PaginationMode.Range, from, limit) { }
}

public sealed record CursorRequest : PaginationRequest
{
    public string? After { get; }
    internal int MaximumCursorLength { get; }

    internal CursorRequest(string? after, int limit, int maximumCursorLength)
        : base(PaginationMode.Cursor, limit)
    {
        After = after;
        MaximumCursorLength = maximumCursorLength;
    }
}
