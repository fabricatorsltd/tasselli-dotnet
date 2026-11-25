namespace Fabricators.Kernel.Common;

/// <summary>
/// Wire-level error category. The numeric values are part of the response
/// contract (clients branch on <c>error.type</c>), so a retained member must
/// never change value. The gaps at 6-8 and 11-13 are retired product-specific
/// slots left reserved on purpose: filling or renumbering them would shift the
/// generic values below and break existing frontends. Product-specific
/// distinctions travel in <see cref="Error.Code"/>, not here (ADR-003).
/// </summary>
public enum ErrorType
{
    Failure = 0,
    Validation = 1,
    Problem = 2,
    NotFound = 3,
    Conflict = 4,
    RequireAuthConfirmation = 5,
    Forbidden = 9,
    Unauthorized = 10,
}
