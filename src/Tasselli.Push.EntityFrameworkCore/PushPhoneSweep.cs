using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Push.EntityFrameworkCore;

internal sealed partial class PushPhoneSweep<TContext>(
    IServiceScopeFactory scopes,
    IPushPhones phones,
    IOptions<PushPhoneSweepOptions> options,
    TimeProvider clock,
    ILogger<PushPhoneSweep<TContext>> log
) : BackgroundService
    where TContext : DbContext
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        PushPhoneSweepOptions ages = options.Value;
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using AsyncServiceScope scope = scopes.CreateAsyncScope();
                int count = await phones.ForgetAsync(
                    scope.ServiceProvider.GetRequiredService<TContext>(),
                    ages.SilentFor,
                    ages.DeadFor,
                    stoppingToken
                );
                if (count > 0)
                {
                    LogForgotten(log, count);
                }
            }
            catch (Exception error)
                when (!stoppingToken.IsCancellationRequested)
            {
                LogFailed(log, error);
            }
            await Task.Delay(ages.Interval, clock, stoppingToken);
        }
    }

    [LoggerMessage(
        LogLevel.Information,
        "{Count} silent or dead phones were removed"
    )]
    private static partial void LogForgotten(ILogger logger, int count);

    [LoggerMessage(LogLevel.Error, "The removal of old phones failed")]
    private static partial void LogFailed(ILogger logger, Exception error);
}
