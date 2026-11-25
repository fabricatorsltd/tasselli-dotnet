namespace Tasselli.Application.Security.Detection;

/// <summary>Error codes of the detection packages.</summary>
public static class DetectionErrors
{
    /// <summary>The decoy or detection key is missing or shorter than 32 bytes.</summary>
    public const string KeyMissing = "Detection.KeyMissing";

    /// <summary>A TenantDomain placement resolved to a public mail domain.</summary>
    public const string DomainRefused = "Detection.DomainRefused";

    /// <summary>A placement key outside [a-z0-9._-]{1,128}.</summary>
    public const string InvalidPlacement = "Detection.InvalidPlacement";

    /// <summary>The placement already holds DecoyOptions.MaxPerPlacement decoys.</summary>
    public const string PlacementFull = "Detection.PlacementFull";

    /// <summary>A registry shard kept changing under concurrent writers.</summary>
    public const string RegistryConflict = "Detection.RegistryConflict";

    /// <summary>The global exclusion list exceeds DecoyOptions.MaxGlobalExclusion.</summary>
    public const string ExclusionTooLarge = "Detection.ExclusionTooLarge";

    /// <summary>Too few crackable candidates pass the password policy.</summary>
    public const string CrackableUnavailable = "Detection.CrackableUnavailable";

    /// <summary>Crackable or TenantDomain without DecoyOptions.AllNodesConfirmed.</summary>
    public const string NodesNotConfirmed = "Detection.NodesNotConfirmed";

    /// <summary>A decoy-reachable request method runs with zero response padding.</summary>
    public const string PaddingRequired = "Detection.PaddingRequired";

    /// <summary>The drill is disabled or the environment is not allowed.</summary>
    public const string DrillRefused = "Detection.DrillRefused";

    /// <summary>A drill run did not see every expected alert delivered.</summary>
    public const string DrillFailed = "Detection.DrillFailed";

    /// <summary>The decoy catalog could not confirm whether a subject is a decoy; nothing was erased.</summary>
    public const string DecoyCheckUnavailable =
        "Detection.DecoyCheckUnavailable";
}
