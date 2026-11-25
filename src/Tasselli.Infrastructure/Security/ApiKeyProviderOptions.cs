namespace Fabricators.Infrastructure.Security;

public sealed class ApiKeyProviderOptions
{
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromMinutes(1);

    public TimeSpan MaximumStaleAge { get; set; } = TimeSpan.FromMinutes(5);

    public int MaximumActiveKeysPerConsumer { get; set; } = 2;

    public TimeSpan MaximumKeyLifetime { get; set; } = TimeSpan.FromDays(90);

    public int UsageChannelCapacity { get; set; } = 4096;

    public int UsageBatchSize { get; set; } = 256;

    internal void Validate()
    {
        if (RefreshInterval <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(RefreshInterval));
        }

        if (MaximumStaleAge < RefreshInterval)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaximumStaleAge),
                "Maximum stale age must be at least one refresh interval.");
        }

        if (MaximumActiveKeysPerConsumer < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(MaximumActiveKeysPerConsumer));
        }

        if (MaximumKeyLifetime <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(MaximumKeyLifetime));
        }

        if (UsageChannelCapacity < 1)
        {
            throw new ArgumentOutOfRangeException(nameof(UsageChannelCapacity));
        }

        if (UsageBatchSize < 1 || UsageBatchSize > UsageChannelCapacity)
        {
            throw new ArgumentOutOfRangeException(nameof(UsageBatchSize));
        }
    }
}
