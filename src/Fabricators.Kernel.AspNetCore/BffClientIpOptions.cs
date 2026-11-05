namespace Fabricators.Kernel.AspNetCore;

/// <summary>Explicit trust contract for a BFF that overwrites and authenticates the visitor IP.</summary>
public sealed class BffClientIpOptions
{
    /// <summary>Enables authenticated BFF IP forwarding. Disabled by default.</summary>
    public bool TrustBffClientIpHeader { get; set; }

    /// <summary>Shared runtime-only secret; between 32 and 4096 characters when forwarding is enabled.</summary>
    public string? BffClientIpSecret { get; set; }

    /// <summary>Header the BFF overwrites with the edge-resolved visitor IP.</summary>
    public string ClientIpHeaderName { get; set; } = "X-Bff-Client-IP";

    /// <summary>Header the BFF overwrites with the shared secret; removed before downstream middleware.</summary>
    public string SecretHeaderName { get; set; } = "X-Bff-Secret";
}
