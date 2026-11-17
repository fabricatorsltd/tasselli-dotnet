namespace Fabricators.Kernel.Common.Pagination;

public enum PaginationMode
{
    Page,
    Range,
    Cursor,
}

[Flags]
public enum PaginationModes
{
    None = 0,
    Page = 1,
    Range = 2,
    Cursor = 4,
    All = Page | Range | Cursor,
}

/// <summary>Immutable endpoint policy; invalid configuration fails at construction.</summary>
public sealed class PaginationPolicy
{
    public static PaginationPolicy Default { get; } = new();
    public PaginationMode DefaultMode { get; }
    public PaginationModes SupportedModes { get; }
    public int DefaultSize { get; }
    public int MaximumSize { get; }
    public int MaximumOffset { get; }
    public int MaximumCursorLength { get; }

    public PaginationPolicy(
        PaginationMode defaultMode = PaginationMode.Page,
        PaginationModes supportedModes = PaginationModes.All,
        int defaultSize = 50,
        int maximumSize = 200,
        int maximumOffset = 1_000_000,
        int maximumCursorLength = 2048
    )
    {
        if (!Enum.IsDefined(defaultMode))
        {
            throw new ArgumentOutOfRangeException(nameof(defaultMode));
        }
        if (
            supportedModes == PaginationModes.None
            || (supportedModes & ~PaginationModes.All) != 0
            || !Supports(supportedModes, defaultMode)
        )
        {
            throw new ArgumentOutOfRangeException(nameof(supportedModes));
        }
        ArgumentOutOfRangeException.ThrowIfLessThan(defaultSize, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumSize, defaultSize);
        // Reserve one extra row for bounded look-ahead queries.
        ArgumentOutOfRangeException.ThrowIfGreaterThan(
            maximumSize,
            int.MaxValue - 1
        );
        ArgumentOutOfRangeException.ThrowIfNegative(maximumOffset);
        ArgumentOutOfRangeException.ThrowIfLessThan(maximumCursorLength, 1);
        DefaultMode = defaultMode;
        SupportedModes = supportedModes;
        DefaultSize = defaultSize;
        MaximumSize = maximumSize;
        MaximumOffset = maximumOffset;
        MaximumCursorLength = maximumCursorLength;
    }

    internal static bool Supports(PaginationModes modes, PaginationMode mode) =>
        (modes & (PaginationModes)(1 << (int)mode)) != 0;
}
