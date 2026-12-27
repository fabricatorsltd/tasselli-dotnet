using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Tasselli.Security.DataProtection;

public static class KeyRingHealthRegistration
{
    /// <summary>
    /// Adds a health check that reads the Data Protection keys from their
    /// storage and decrypts the current one. Storage that does not answer, no
    /// key, or no valid key this instance can decrypt gives failureStatus,
    /// Unhealthy by default. A ring with no key that is valid now, whose
    /// current key only another instance can decrypt while an older valid one
    /// works here, or whose current key is stored in clear although new keys
    /// are encrypted, gives Degraded. It never creates a key. The tag is "ready"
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
        builder.Services.AddKeyRingReader();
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

    internal static void AddKeyRingReader(this IServiceCollection services) =>
        services.TryAddSingleton(provider => new KeyRingReader(
            provider.GetRequiredService<IKeyManager>(),
            provider.GetRequiredService<IOptions<KeyManagementOptions>>(),
            provider.GetService<TimeProvider>() ?? TimeProvider.System
        ));
}

// Says at start what the health check says, for a host that does not map it.
// It waits for nothing: storage that is slow or down does not hold the host.
internal sealed class KeyRingStartWarning(
    KeyRingReader reader,
    ILogger<KeyRingStartWarning> logger
) : IHostedLifecycleService
{
    public Task StartedAsync(CancellationToken cancellationToken)
    {
        _ = WarnAsync();
        return Task.CompletedTask;
    }

    public Task StartingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    private async Task WarnAsync()
    {
        KeyRingReading reading = await reader.ReadAsync();
        if (reading.InClear)
        {
            logger.LogWarning("{Description}", reading.Description);
        }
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
    string? Description,
    bool InClear = false
);

// The key manager has no asynchronous read. Checks share the read in progress,
// so storage that hangs holds one thread and not one more per probe. A read
// that never returns keeps the check failing until a restart.
internal sealed class KeyRingReader(
    IKeyManager keys,
    IOptions<KeyManagementOptions> options,
    TimeProvider clock
)
{
    // Data Protection marks with it each value that an encryptor replaces.
    private static readonly XName RequiresEncryption = XName.Get(
        "requiresEncryption",
        "http://schemas.asp.net/2015/03/dataProtection"
    );

    // Data Protection accepts the same clock difference between instances.
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(5);

    private readonly Lock _gate = new();
    private Task<KeyRingReading>? _running;

    // A stored key never changes, so the storage is asked once for each.
    private Guid? _encrypted;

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

    // Only where new keys are encrypted: elsewhere the host chose it.
    private bool InClear(Guid id)
    {
        if (
            _encrypted == id
            || options.Value
                is not { XmlEncryptor: not null, XmlRepository: { } storage }
        )
        {
            return false;
        }
        bool clear = storage
            .GetAllElements()
            .Any(element =>
                element.Name.LocalName == "key"
                && (Guid?)element.Attribute("id") == id
                && element
                    .Descendants()
                    .Any(item =>
                        item.Attribute(RequiresEncryption) is not null
                        || item.Name.LocalName == "unencryptedKey"
                    )
            );
        if (!clear)
        {
            _encrypted = id;
        }
        return clear;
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
                0 when InClear(valid[0].KeyId) => new(
                    HealthStatus.Degraded,
                    "The current key is stored in clear, from before keys were encrypted. Create a new key and keep the old one, which still reads what it protected.",
                    true
                ),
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
