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
    /// Build a <see cref="DateTimeOffset"/> whose offset matches the caller's
    /// zone. The single-arg <c>DateTimeOffset(DateTime)</c> ctor stamps an
    /// Unspecified-Kind value with the SERVER's offset (UTC in our container),
    /// which serializes as <c>+00:00</c> and makes the FE render Rome 20:45 as
    /// 22:45. Use this wherever a handler ships a stored-UTC date to clients.
    /// </summary>
    public static DateTimeOffset ToTargetOffset(this ITimeZoneContext ctx, DateTime utcDate)
    {
        var utc = DateTime.SpecifyKind(utcDate, DateTimeKind.Utc);
        return TimeZoneInfo.ConvertTime(new DateTimeOffset(utc, TimeSpan.Zero), ctx.TimeZone);
    }

    /// <summary>Nullable overload: passes <c>null</c> through untouched.</summary>
    public static DateTimeOffset? ToTargetOffset(this ITimeZoneContext ctx, DateTime? utcDate) =>
        utcDate is { } value ? ctx.ToTargetOffset(value) : null;
}
