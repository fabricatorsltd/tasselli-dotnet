namespace Fabricators.Application.Services;

/// <summary>
/// Request-scoped timezone resolved from the caller's <c>x-timezone</c> header.
/// Handlers inject this to localize stored-UTC timestamps at the response
/// boundary; the database keeps everything in UTC. Populated by the host's
/// timezone middleware.
/// </summary>
public interface ITimeZoneContext
{
    /// <summary>Resolved IANA zone id (e.g. <c>Europe/Rome</c>).</summary>
    string TimeZoneId { get; }

    /// <summary>Resolved zone used to shift outgoing timestamps.</summary>
    TimeZoneInfo TimeZone { get; }
}

/// <summary>
/// Helpers that stamp a stored-UTC <see cref="DateTime"/> with the caller's
/// offset so the wire value carries the user's zone, not the server's.
/// </summary>
public static class TimeZoneContextExtensions
{
    /// <summary>
    /// Convert a known stored-UTC value for presentation. Unspecified kind is
    /// supported only for the existing trusted UTC storage contract. Local kind
    /// is rejected: re-tagging local wall-clock time would change the instant.
    /// New input contracts should use offset-qualified DateTimeOffset instead.
    /// </summary>
    public static DateTimeOffset ToTargetOffset(
        this ITimeZoneContext ctx,
        DateTime utcDate
    )
    {
        ArgumentNullException.ThrowIfNull(ctx);
        if (utcDate.Kind == DateTimeKind.Local)
        {
            throw new ArgumentException(
                "A stored-UTC timestamp is required.",
                nameof(utcDate)
            );
        }
        var utc = DateTime.SpecifyKind(utcDate, DateTimeKind.Utc);
        return TimeZoneInfo.ConvertTime(
            new DateTimeOffset(utc, TimeSpan.Zero),
            ctx.TimeZone
        );
    }

    /// <summary>Nullable overload: passes <c>null</c> through untouched.</summary>
    public static DateTimeOffset? ToTargetOffset(
        this ITimeZoneContext ctx,
        DateTime? utcDate
    ) => utcDate is { } value ? ctx.ToTargetOffset(value) : null;
}
