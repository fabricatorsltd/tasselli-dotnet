using System.Collections.Immutable;
using Fabricators.Application.Security.Detection;

namespace Fabricators.Detection;

/// <summary>Trusted host configuration of decoys. ToString is redacted.</summary>
public sealed class DecoyOptions
{
    /// <summary>The minimum decoy key length in bytes.</summary>
    public const int MinimumKeyBytes = 32;

    /// <summary>The decoy key: encrypts the registry and derives decoy values; at least 32 random bytes.</summary>
    public ImmutableArray<byte> Key { get; set; } = [];

    /// <summary>Earlier decoy keys, tried by key id until RekeyAsync re-encrypted every shard.</summary>
    public ImmutableArray<ImmutableArray<byte>> RetiredKeys { get; set; } = [];

    /// <summary>PEM P-256 public keys the registry export is encrypted to; at least one.</summary>
    public ImmutableArray<string> EscrowRecipients { get; set; } = [];

    /// <summary>The default login domain mode; TenantDomain needs AllNodesConfirmed.</summary>
    public DecoyDomainMode DomainMode { get; set; } =
        DecoyDomainMode.OperatorDomains;

    /// <summary>The product's existing system actor key, written on decoy provisioning rows.</summary>
    public string ProvisioningActorKey { get; set; } = "";

    /// <summary>Draws crackable candidates at start and refuses to start when too few pass the policy.</summary>
    public bool ValidateCrackableAtStartup { get; set; } = true;

    /// <summary>Gives decoys crackable passwords; needs AllNodesConfirmed. Default false.</summary>
    public bool Crackable { get; set; }

    /// <summary>The host asserts that every node runs a version that knows decoys.</summary>
    public bool AllNodesConfirmed { get; set; }

    /// <summary>Reserved; only meaningful under option B, which is not shipped. Must stay false.</summary>
    public bool EnrollSecondFactor { get; set; }

    /// <summary>Also asks IDecoyAccountWriter to create a product row for planted credentials.</summary>
    public bool CreateCredentialRow { get; set; } = true;

    /// <summary>Decoys per placement, 1 to 64.</summary>
    public int MaxPerPlacement { get; set; } = 16;

    /// <summary>The largest global exclusion list, 1 to 1,500, all lists of one statement.</summary>
    public int MaxGlobalExclusion { get; set; } = 1000;

    /// <summary>How often each node reloads changed registry shards.</summary>
    public TimeSpan RefreshInterval { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>The period over which missing decoys are created at random times.</summary>
    public TimeSpan ProvisionSpread { get; set; } = TimeSpan.FromDays(14);

    /// <summary>Redacted.</summary>
    public override string ToString() => "[decoy options]";
}
