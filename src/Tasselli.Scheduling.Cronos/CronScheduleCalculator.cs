using Cronos;
using Fabricators.Application.Scheduling;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Scheduling.Cronos;

public sealed class CronScheduleCalculator : IScheduleCalculator
{
    public DateTimeOffset? Next(
        ScheduleDefinition schedule,
        DateTimeOffset after
    )
    {
        ArgumentNullException.ThrowIfNull(schedule);
        ArgumentException.ThrowIfNullOrWhiteSpace(schedule.Expression);
        ArgumentException.ThrowIfNullOrWhiteSpace(schedule.TimeZoneId);
        if (schedule.Expression.Length > 200)
        {
            throw new ArgumentException("Cron expression is too long.");
        }
        var cron = CronExpression.Parse(schedule.Expression);
        var zone = TimeZoneInfo.FindSystemTimeZoneById(schedule.TimeZoneId);
        DateTime? next = cron.GetNextOccurrence(after.UtcDateTime, zone);
        return next.HasValue
            ? new DateTimeOffset(next.Value, TimeSpan.Zero)
            : null;
    }
}

public static class CronRegistration
{
    public static IServiceCollection AddFabricatorsScheduling(
        this IServiceCollection services
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<IScheduleCalculator, CronScheduleCalculator>();
        return services;
    }
}
