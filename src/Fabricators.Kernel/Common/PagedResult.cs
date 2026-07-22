namespace Fabricators.Kernel.Common;

/// <summary>
/// Generic wire format for paginated list endpoints. Returned inside a
/// <see cref="ResultEnvelope{T}"/> just like any other API response, so the
/// client unwraps the envelope first and then reads <see cref="Items"/> /
/// <see cref="TotalCount"/>.
/// </summary>
public sealed record PagedResult<T>(
    IReadOnlyList<T> Items,
    int Page,
    int PageSize,
    int TotalCount)
{
    public int TotalPages => PageSize <= 0 ? 0 : (int)Math.Ceiling((double)TotalCount / PageSize);
}
