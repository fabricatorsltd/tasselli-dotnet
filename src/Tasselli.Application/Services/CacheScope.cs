using System.Globalization;

namespace Fabricators.Application.Services;

public sealed record CacheScope(string Tenant, string Company, string App)
{
    public string Key(string resource, long revision = 1)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(revision);
        return string.Join(
            ':',
            // Frozen pre-rename value: stored and in-flight data use it.
            "fabricators",
            Escape(Tenant),
            Escape(Company),
            Escape(App),
            revision.ToString(CultureInfo.InvariantCulture),
            Escape(resource)
        );
    }

    private static string Escape(string value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(value);
        if (value.Length > 200 || value.Any(char.IsControl))
        {
            throw new ArgumentException("Cache key segment is invalid.");
        }
        return Uri.EscapeDataString(value);
    }
}
