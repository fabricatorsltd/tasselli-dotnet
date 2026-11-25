namespace Fabricators.Application.Localization;

/// <summary>
/// Bounds applied by <see cref="TranslationCatalogComposer"/>. Defaults keep
/// the original limits; raised values stay under fixed hard caps.
/// </summary>
public sealed class TranslationCatalogOptions
{
    public int MaximumMessages { get; set; } = 5000;
    public int MaximumKeyLength { get; set; } = 256;
    public int MaximumMessageLength { get; set; } = 16384;

    /// <summary>Key plus value characters in one input catalog.</summary>
    public int MaximumCatalogLength { get; set; } = 1_048_576;

    /// <summary>Distinct keys after tenant overrides are applied.</summary>
    public int MaximumComposedMessages { get; set; } = 5000;

    public bool IsValid() =>
        MaximumMessages is >= 1 and <= 100_000
        && MaximumKeyLength is >= 1 and <= 4096
        && MaximumMessageLength is >= 1 and <= 1_048_576
        && MaximumCatalogLength is >= 1 and <= 134_217_728
        && MaximumComposedMessages >= MaximumMessages
        && MaximumComposedMessages <= 200_000;
}
