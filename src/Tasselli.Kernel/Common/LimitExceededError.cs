namespace Fabricators.Kernel.Common;

/// <summary>
/// A write refused by a plan or quota limit, returned as a 409 that carries the limit key, the maximum and the
/// current usage, so the client can name the limit with "used / max". The code is fixed so clients branch on one
/// value whatever the limit; <see cref="LimitKey"/> tells the limits apart.
/// </summary>
public sealed record LimitExceededError : Error
{
    public const string DefaultCode = "Licensing.LimitExceeded";

    public LimitExceededError(string limitKey, int max, int used)
        : base(DefaultCode, $"Plan limit reached for '{limitKey}' ({used} of {max}).", ErrorType.Conflict)
    {
        LimitKey = limitKey;
        Max = max;
        Used = used;
    }

    /// <summary>The product-defined key of the limit that refused the write.</summary>
    public string LimitKey { get; }

    /// <summary>The limit for <see cref="LimitKey"/>.</summary>
    public int Max { get; }

    /// <summary>The usage of <see cref="LimitKey"/> before the refused write.</summary>
    public int Used { get; }
}
