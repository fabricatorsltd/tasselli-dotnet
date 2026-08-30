namespace Fabricators.Kernel.Security;

/// <summary>Stable claim names shared by machine-to-machine consumers.</summary>
public static class FabricatorsClaimTypes
{
    public const string ConsumerId = "fabricators:consumer_id";
    public const string ConsumerName = "fabricators:consumer_name";
    public const string KeyId = "fabricators:key_id";
    public const string Scope = "fabricators:scope";
}
