namespace Tasselli.Kernel.Net;

// The cookies of a Cookie header by their exact name: the cookie collection of
// ASP.NET Core compares names without their case.
internal static class RequestCookies
{
    // The number of cookies with the name; value is that of the last one.
    internal static int Read(
        IEnumerable<string?> headers,
        string name,
        out string? value
    )
    {
        string? found = null;
        int count = 0;
        foreach (string? header in headers)
        {
            foreach (string item in (header ?? "").Split(';'))
            {
                string pair = item.Trim(' ', '\t');
                int end = pair.IndexOf('=', StringComparison.Ordinal);
                if (
                    end >= 0
                    && pair.AsSpan(0, end)
                        .TrimEnd(" \t")
                        .Equals(name, StringComparison.Ordinal)
                )
                {
                    count++;
                    found = pair[(end + 1)..].TrimStart(' ', '\t');
                }
            }
        }
        value = found is null ? null : Uri.UnescapeDataString(found);
        return count;
    }

    // Null when the cookie is missing or repeated.
    internal static string? Single(IEnumerable<string?> headers, string name) =>
        Read(headers, name, out string? value) == 1 ? value : null;
}
