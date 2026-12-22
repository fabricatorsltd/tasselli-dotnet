using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Tasselli.Security.DataProtection;

public static class KeyRingHealthRegistration
{
    /// <summary>
    /// Adds a health check that reads the Data Protection keys from their
    /// storage and decrypts the current one. Storage that does not answer, no
    /// key, or no valid key this instance can decrypt gives failureStatus,
    /// Unhealthy by default. A ring with no key that is valid now, or whose
    /// current key only another instance can decrypt while an older valid one
    /// works here, gives Degraded. It never creates a key. The tag is "ready"
    /// and the timeout 5 seconds unless you pass others.
    /// </summary>
    public static IHealthChecksBuilder AddTasselliKeyRing(
        this IHealthChecksBuilder builder,
        string name = "tasselli-key-ring",
        HealthStatus? failureStatus = null,
        IEnumerable<string>? tags = null,
        TimeSpan? timeout = null
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        builder.Services.TryAddSingleton(services => new KeyRingReader(
            services.GetRequiredService<IKeyManager>(),
            services.GetService<TimeProvider>() ?? TimeProvider.System
        ));
        return builder.Add(
            new HealthCheckRegistration(
                name,
                services => new KeyRingHealthCheck(
                    services.GetRequiredService<KeyRingReader>()
                ),
                failureStatus,
                tags ?? ["ready"],
                timeout ?? TimeSpan.FromSeconds(5)
            )
        );
    }
}

internal sealed class KeyRingHealthCheck(KeyRingReader reader) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context,
        CancellationToken cancellationToken = default
    )
    {
        KeyRingReading reading = await reader
            .ReadAsync()
            .WaitAsync(cancellationToken);
        return new HealthCheckResult(
            reading.Status ?? context.Registration.FailureStatus,
            reading.Description
        );
    }
}

// A null status stands for the failure status of the registration.
internal sealed record KeyRingReading(
    HealthStatus? Status,
    string? Description
);

// The key manager has no asynchronous read. Checks share the read in progress,
// so storage that hangs holds one thread and not one more per probe. A read
// that never returns keeps the check failing until a restart.
internal sealed class KeyRingReader(IKeyManager keys, TimeProvider clock)
{
    // Data Protection accepts the same clock difference between instances.
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    private readonly Lock _gate = new();
    private Task<KeyRingReading>? _running;

    public Task<KeyRingReading> ReadAsync()
    {
        lock (_gate)
        {
            if (_running is null || _running.IsCompleted)
            {
                _running = Task.Run(Read);
            }
            return _running;
        }
    }

    private static bool CanDecrypt(IKey key)
    {
        try
        {
            return key.CreateEncryptor() is not null;
        }
        catch (Exception)
        {
            return false;
        }
    }

    // Never throws: an exception message can carry storage details.
    private KeyRingReading Read()
    {
        try
        {
            DateTimeOffset now = clock.GetUtcNow();
            IKey[] live = [.. keys.GetAllKeys().Where(key => !key.IsRevoked)];
            if (live.Length == 0)
            {
                return new(null, "The key ring has no key.");
            }
            IKey[] valid =
            [
                .. live.Where(key =>
                        key.ActivationDate <= now + ClockSkew
                        && key.ExpirationDate > now
                    )
                    .OrderByDescending(key => key.ActivationDate),
            ];
            if (valid.Length == 0)
            {
                return new(
                    HealthStatus.Degraded,
                    "The key ring has no key that is valid now."
                );
            }
            return Array.FindIndex(valid, CanDecrypt) switch
            {
                0 => new(HealthStatus.Healthy, null),
                < 0 => new(null, "No valid key could be decrypted."),
                _ => new(
                    HealthStatus.Degraded,
                    "The current key could not be decrypted; an older one could."
                ),
            };
        }
        catch (Exception error)
        {
            return new(
                null,
                $"The key ring could not be read ({error.GetType().Name})."
            );
        }
    }
}
