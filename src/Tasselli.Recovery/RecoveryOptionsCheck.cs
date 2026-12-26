using Microsoft.Extensions.Options;

namespace Tasselli.Recovery;

// Runs at the start of a host and at the first use in a command, which starts
// none.
internal sealed class RecoveryOptionsCheck : IValidateOptions<RecoveryOptions>
{
    public static readonly TimeSpan MaximumClockSkew = TimeSpan.FromDays(1);

    public ValidateOptionsResult Validate(
        string? name,
        RecoveryOptions options
    ) =>
        !IsEnvironment(options.Environment)
            ? ValidateOptionsResult.Fail(
                "RecoveryOptions.Environment has 1 to 64 characters, without spaces around them."
            )
        : options.Generation is not >= 0
            ? ValidateOptionsResult.Fail(
                "RecoveryOptions.Generation is required, 0 or more: keep it in the deployment configuration, one value for every process."
            )
        : options.MaxClockSkew < TimeSpan.Zero
        || options.MaxClockSkew > MaximumClockSkew
            ? ValidateOptionsResult.Fail(
                "RecoveryOptions.MaxClockSkew is between zero and one day."
            )
        : ValidateOptionsResult.Success;

    public static bool IsEnvironment(string? value) =>
        value is { Length: > 0 and <= 64 }
        && !char.IsWhiteSpace(value[0])
        && !char.IsWhiteSpace(value[^1])
        && !value.Any(char.IsControl);
}
