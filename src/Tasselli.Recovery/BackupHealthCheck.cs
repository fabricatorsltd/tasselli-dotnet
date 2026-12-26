using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Tasselli.Recovery;

/// <summary>Registers the health check of the backups.</summary>
public static class BackupHealthRegistration
{
    /// <summary>
    /// Adds the health check "tasselli-backups" over the registered
    /// IBackupStatusSource. It is Degraded when a configured backup has no
    /// status, its last success is missing, too old or in the future, a failure
    /// is not older than that success, its restore test is missing, too old or
    /// in the future while a limit is set, or the source throws or does not
    /// answer within 5 seconds. The data gives the reason for each such backup
    /// by its name. The tag is "backup", not "ready". Throws when no backup is
    /// added.
    /// </summary>
    public static IHealthChecksBuilder AddTasselliBackups(
        this IHealthChecksBuilder builder,
        Action<BackupHealthOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new BackupHealthOptions();
        configure(options);
        if (options.Rules.Count == 0)
        {
            throw new ArgumentException(
                "No backup is added.",
                nameof(configure)
            );
        }
        BackupRule[] rules = [.. options.Rules];
        builder.Services.TryAddSingleton(services => new BackupMonitor(
            services.GetService<TimeProvider>() ?? TimeProvider.System
        ));
        return builder.Add(
            new HealthCheckRegistration(
                "tasselli-backups",
                services => new BackupHealthCheck(
                    services.GetRequiredService<IBackupStatusSource>(),
                    rules,
                    services.GetRequiredService<BackupMonitor>()
                ),
                HealthStatus.Degraded,
                ["backup"]
            )
        );
    }
}

// Reports error types only: exception messages can carry addresses of the
// system that keeps the status.
internal sealed class BackupHealthCheck(
    IBackupStatusSource source,
    IReadOnlyList<BackupRule> rules,
    BackupMonitor monitor
) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default
    )
    {
        string?[] problems = await Task.WhenAll(
            rules.Select(rule => ProblemAsync(rule, cancellationToken))
        );
        var data = new Dictionary<string, object>();
        for (int i = 0; i < problems.Length; i++)
        {
            if (problems[i] is { } problem)
            {
                data[rules[i].Name] = problem;
            }
        }
        return data.Count == 0
            ? HealthCheckResult.Healthy()
            : HealthCheckResult.Degraded(
                $"Backups that need attention: {string.Join(", ", data.Keys)}.",
                data: data
            );
    }

    private static string? Problem(
        BackupRule rule,
        BackupStatus? status,
        DateTimeOffset now
    )
    {
        if (status is null)
        {
            return "no-status";
        }
        var found = new List<string>(3);
        if (status.LastSuccess is not { } success)
        {
            found.Add("no-success");
        }
        else if (success > now)
        {
            found.Add("success-in-future");
        }
        else if (now - success > rule.MaximumAge)
        {
            found.Add("success-too-old");
        }
        if (
            status.LastFailure is { } failure
            && !(status.LastSuccess > failure)
        )
        {
            found.Add("failed");
        }
        if (rule.MaximumRestoreTestAge is { } testAge)
        {
            if (status.LastRestoreTest is not { } test)
            {
                found.Add("no-restore-test");
            }
            else if (test > now)
            {
                found.Add("restore-test-in-future");
            }
            else if (now - test > testAge)
            {
                found.Add("restore-test-too-old");
            }
        }
        return found.Count == 0 ? null : string.Join(", ", found);
    }

    private async Task<string?> ProblemAsync(
        BackupRule rule,
        CancellationToken cancellationToken
    )
    {
        try
        {
            BackupStatus? status = await monitor.ReadAsync(
                source,
                rule.Name,
                cancellationToken
            );
            monitor.Note(rule.Name, status);
            // Read after the answer: a backup can end while the source reads.
            return Problem(rule, status, monitor.Clock.GetUtcNow());
        }
        catch (Exception error)
        {
            // Not thrown on: the health service would publish its message.
            cancellationToken.ThrowIfCancellationRequested();
            return error.GetType().Name;
        }
    }
}
