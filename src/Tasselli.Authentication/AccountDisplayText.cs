using System.Buffers;
using System.Globalization;
using System.Text;
using Fabricators.Application.Security.StrongAuthentication;

namespace Fabricators.Authentication;

internal static class AccountDisplayText
{
    // WebAuthn authenticators must store at least 64 bytes of a name and may
    // truncate beyond it, so a longer value is rejected rather than cut. The
    // same cap keeps a TOTP label short enough for authenticator apps.
    private const int MaximumBytes = 64;

    public static async ValueTask<AccountDisplayNames?> DescribeAsync(
        IAccountDisplayNameSource? source,
        AuthenticationAccount account,
        CancellationToken cancellationToken
    )
    {
        if (source is null)
        {
            return null;
        }
        AccountDisplayNames? names = await source.DescribeAsync(
            account,
            cancellationToken
        );
        cancellationToken.ThrowIfCancellationRequested();
        return names;
    }

    public static string? Clean(string? value)
    {
        string? trimmed = value?.Trim();
        if (string.IsNullOrEmpty(trimmed) || !TryNormalize(ref trimmed))
        {
            return null;
        }
        int bytes = 0;
        for (int index = 0; index < trimmed.Length; )
        {
            if (
                Rune.DecodeFromUtf16(
                    trimmed.AsSpan(index),
                    out Rune rune,
                    out int consumed
                ) != OperationStatus.Done
                || Rune.GetUnicodeCategory(rune)
                    is UnicodeCategory.Control
                        or UnicodeCategory.Format
                        or UnicodeCategory.PrivateUse
                        or UnicodeCategory.Surrogate
                        or UnicodeCategory.OtherNotAssigned
                        or UnicodeCategory.LineSeparator
                        or UnicodeCategory.ParagraphSeparator
            )
            {
                return null;
            }
            bytes += rune.Utf8SequenceLength;
            if (bytes > MaximumBytes)
            {
                return null;
            }
            index += consumed;
        }
        return trimmed;
    }

    // Normalize throws on a lone surrogate, which is rejected anyway.
    private static bool TryNormalize(ref string value)
    {
        try
        {
            value = value.Normalize(NormalizationForm.FormC);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }
}
