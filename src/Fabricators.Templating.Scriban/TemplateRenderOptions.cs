namespace Fabricators.Templating.Scriban;

/// <summary>Trusted host budgets; never bind directly from a render request.</summary>
public sealed class TemplateRenderOptions
{
    public int MaximumSourceCharacters { get; set; } = 65_536;
    public int MaximumModelCharacters { get; set; } = 1_048_576;
    public int MaximumOutputCharacters { get; set; } = 1_048_576;
    public int MaximumLoopIterations { get; set; } = 10_000;

    public bool IsValid() =>
        MaximumSourceCharacters is >= 1 and <= 1_048_576
        && MaximumModelCharacters is >= 1 and <= 16_777_216
        && MaximumOutputCharacters is >= 1 and <= 1_048_576
        && MaximumLoopIterations is >= 1 and <= 100_000;
}
