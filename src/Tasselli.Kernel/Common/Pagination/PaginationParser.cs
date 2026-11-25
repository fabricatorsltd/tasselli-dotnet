namespace Fabricators.Kernel.Common.Pagination;

public static class PaginationParser
{
    public const string InvalidRequestCode = "Pagination.InvalidRequest";

    public static Result<PaginationRequest> Parse(
        PaginationInput input,
        PaginationPolicy? policy = null
    )
    {
        ArgumentNullException.ThrowIfNull(input);
        policy ??= PaginationPolicy.Default;
        bool page = input.Page.HasValue || input.PageSize.HasValue;
        bool range = input.From.HasValue || input.To.HasValue;
        bool cursor = input.After is not null || input.Limit.HasValue;
        int selected = (page ? 1 : 0) + (range ? 1 : 0) + (cursor ? 1 : 0);
        if (selected > 1)
        {
            return Invalid();
        }
        PaginationMode mode =
            page ? PaginationMode.Page
            : range ? PaginationMode.Range
            : cursor ? PaginationMode.Cursor
            : policy.DefaultMode;
        if (!PaginationPolicy.Supports(policy.SupportedModes, mode))
        {
            return Invalid();
        }
        if (mode == PaginationMode.Cursor)
        {
            int limit = input.Limit ?? policy.DefaultSize;
            return
                ValidSize(limit, policy)
                && (
                    input.After is null
                    || ValidCursor(input.After, policy.MaximumCursorLength)
                )
                ? Result.Success<PaginationRequest>(
                    new CursorRequest(
                        input.After,
                        limit,
                        policy.MaximumCursorLength
                    )
                )
                : Invalid();
        }
        if (mode == PaginationMode.Range)
        {
            if (range && (!input.From.HasValue || !input.To.HasValue))
            {
                return Invalid();
            }
            int from = input.From ?? 0;
            long size = (long)(input.To ?? policy.DefaultSize) - from;
            return
                from >= 0
                && from <= policy.MaximumOffset
                && size > 0
                && size <= policy.MaximumSize
                ? Result.Success<PaginationRequest>(
                    new RangeRequest(from, (int)size)
                )
                : Invalid();
        }
        int number = input.Page ?? 1;
        int pageSize = input.PageSize ?? policy.DefaultSize;
        long offset = ((long)number - 1) * pageSize;
        return
            number > 0
            && ValidSize(pageSize, policy)
            && offset <= policy.MaximumOffset
            && offset <= int.MaxValue
            ? Result.Success<PaginationRequest>(
                new PageRequest(number, (int)offset, pageSize)
            )
            : Invalid();
    }

    internal static bool ValidCursor(string cursor, int maximumLength) =>
        cursor.Length > 0
        && cursor.Length <= maximumLength
        && !cursor.Any(value =>
            char.IsControl(value) || char.IsWhiteSpace(value)
        );

    internal static Result<PaginationRequest> Invalid() =>
        Result.Failure<PaginationRequest>(
            Error.Validation(
                InvalidRequestCode,
                "Pagination parameters are invalid, conflicting or unsupported."
            )
        );

    private static bool ValidSize(int size, PaginationPolicy policy) =>
        size > 0 && size <= policy.MaximumSize;
}
