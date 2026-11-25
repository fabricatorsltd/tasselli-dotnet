namespace Fabricators.Application.Scheduling;

public sealed record ScheduleDefinition(string Expression, string TimeZoneId);

public interface IScheduleCalculator
{
    DateTimeOffset? Next(ScheduleDefinition schedule, DateTimeOffset after);
}
