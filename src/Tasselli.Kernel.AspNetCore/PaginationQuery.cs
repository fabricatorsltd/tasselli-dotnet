using System.Globalization;
using Fabricators.Kernel.Common;
using Fabricators.Kernel.Common.Pagination;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Kernel.AspNetCore;

public static class PaginationQuery
{
    /// <summary>Reads only pagination keys; application filter keys remain application-owned.</summary>
    public static Result<PaginationRequest> ReadPagination(
        this HttpRequest request,
        PaginationPolicy? policy = null
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        IQueryCollection query = request.Query;
        string[] names = ["page", "pageSize", "from", "to", "after", "limit"];
        foreach (string name in names)
        {
            if (
                query.TryGetValue(
                    name,
                    out Microsoft.Extensions.Primitives.StringValues values
                ) && (values.Count != 1 || string.IsNullOrEmpty(values[0]))
            )
            {
                return Invalid();
            }
        }
        if (
            !TryNumber(query, "page", out int? page)
            || !TryNumber(query, "pageSize", out int? size)
            || !TryNumber(query, "from", out int? from)
            || !TryNumber(query, "to", out int? to)
            || !TryNumber(query, "limit", out int? limit)
        )
        {
            return Invalid();
        }
        return PaginationParser.Parse(
            new(
                page,
                size,
                from,
                to,
                query.TryGetValue(
                    "after",
                    out Microsoft.Extensions.Primitives.StringValues after
                )
                    ? after[0]
                    : null,
                limit
            ),
            policy
        );
    }

    private static bool TryNumber(
        IQueryCollection query,
        string name,
        out int? value
    )
    {
        value = null;
        if (
            !query.TryGetValue(
                name,
                out Microsoft.Extensions.Primitives.StringValues raw
            )
        )
        {
            return true;
        }
        if (
            raw[0] is not { Length: > 0 } text
            || text.Any(character => !char.IsAsciiDigit(character))
            || !int.TryParse(
                text,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int number
            )
        )
        {
            return false;
        }
        value = number;
        return true;
    }

    private static Result<PaginationRequest> Invalid() =>
        Result.Failure<PaginationRequest>(
            Error.Validation(
                PaginationParser.InvalidRequestCode,
                "Pagination parameters are invalid, conflicting or unsupported."
            )
        );
}
