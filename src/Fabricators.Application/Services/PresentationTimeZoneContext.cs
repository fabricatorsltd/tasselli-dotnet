using Fabricators.Kernel.Common;

namespace Fabricators.Application.Services;

/// <summary>
/// Adapts the same immutable presentation snapshot for existing timezone-aware
/// handlers. Construct explicitly in a job with its user's/team's preferences;
/// never register a process-global mutable timezone context.
/// </summary>
public sealed class PresentationTimeZoneContext(
    RequestPresentation presentation
) : ITimeZoneContext
{
    public string TimeZoneId => presentation.TimeZone.Id;
    public TimeZoneInfo TimeZone => presentation.TimeZone;
}
