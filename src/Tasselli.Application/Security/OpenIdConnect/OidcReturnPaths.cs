using System.Text;

namespace Tasselli.Application.Security.OpenIdConnect;

/// <summary>
/// The local page an OIDC flow returns to. Every flow takes a path of this
/// site without a query; a provider reauthentication also takes a query, so a
/// step-up returns to the page that asked for it.
/// </summary>
internal static class OidcReturnPaths
{
    internal const int MaximumLength = 512;

    private static readonly Uri Probe = new("https://return-path.invalid/");

    internal static bool IsLocal(string? path, bool allowQuery)
    {
        if (
            string.IsNullOrWhiteSpace(path)
            || path.Length > MaximumLength
            || path[0] != '/'
            || path.Any(char.IsControl)
            || path.Contains('\\')
            || path.Contains('#')
        )
        {
            return false;
        }
        int mark = path.IndexOf('?');
        string local = mark < 0 ? path : path[..mark];
        if (
            local.StartsWith("//", StringComparison.Ordinal)
            || local.Contains('%')
        )
        {
            return false;
        }
        if (mark < 0)
        {
            return true;
        }
        if (
            !allowQuery
            || path.Contains("//", StringComparison.Ordinal)
            || !Query(path.AsSpan(mark + 1))
        )
        {
            return false;
        }
        // The same origin once a browser resolves it, as a last check.
        return Uri.TryCreate(Probe, path, out Uri? resolved)
            && resolved.Authority == Probe.Authority
            && resolved.Scheme == Probe.Scheme;
    }

    // The path as a Location header carries it: a server refuses a header with
    // characters outside ASCII, so those are percent-encoded as UTF-8.
    internal static string ToLocation(string path) =>
        Ascii.IsValid(path)
            ? path
            : string.Concat(
                path.EnumerateRunes()
                    .Select(rune =>
                        rune.IsAscii
                            ? rune.ToString()
                            : Uri.EscapeDataString(rune.ToString())
                    )
            );

    // RFC 3986 query characters, ASCII only, with percent-encoding that never
    // spells a slash, a backslash, a percent sign or a control character.
    private static bool Query(ReadOnlySpan<char> query)
    {
        for (int i = 0; i < query.Length; i++)
        {
            char c = query[i];
            if (c == '%')
            {
                if (
                    i + 2 >= query.Length
                    || !char.IsAsciiHexDigit(query[i + 1])
                    || !char.IsAsciiHexDigit(query[i + 2])
                )
                {
                    return false;
                }
                int value = Convert.ToInt32(
                    query.Slice(i + 1, 2).ToString(),
                    16
                );
                if (value is < 0x20 or 0x7f or '/' or '\\' or '%')
                {
                    return false;
                }
                i += 2;
            }
            else if (
                !char.IsAsciiLetterOrDigit(c)
                && "-._~!$&'()*+,;=:@/?".IndexOf(c) < 0
            )
            {
                return false;
            }
        }
        return true;
    }
}
