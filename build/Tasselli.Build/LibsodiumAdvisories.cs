using System.Text.Json;
using System.Text.RegularExpressions;

namespace Tasselli.Build;

// build/libsodium-advisories.json: the libsodium versions with a known flaw,
// kept by hand because no package database lists them (RFC 0016). An entry
// covers the nuget.org versions from "introduced" up to, and without, "fixed".
// A null "introduced" means every version before "fixed", and a null "fixed"
// that no version has the fix. State only a range that a source gives.
internal static partial class LibsodiumAdvisories
{
    private static readonly JsonSerializerOptions Strict = new(
        JsonSerializerDefaults.Strict
    )
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    public static Entry[] Load() =>
        Parse(
            File.ReadAllText(
                Path.Combine(Program.Root, "build", "libsodium-advisories.json")
            )
        );

    public static Entry[] Parse(string json)
    {
        Entry[] entries;
        try
        {
            entries = JsonSerializer.Deserialize<Entry[]>(json, Strict) ?? [];
        }
        catch (JsonException error)
        {
            throw Invalid(error.Message);
        }
        if (entries.Length == 0)
        {
            throw Invalid("it has no entry.");
        }
        foreach (Entry entry in entries)
        {
            Verify(entry);
        }
        if (
            entries
                .DistinctBy(entry => (entry.Cve, entry.Introduced, entry.Fixed))
                .Count() != entries.Length
        )
        {
            throw Invalid("an entry is there twice.");
        }
        return entries;
    }

    // The package can have a fourth number (1.0.20.2). A missing number
    // counts as zero, so 1.0.22 equals 1.0.22.0.
    public static Version? ParseVersion(string? text)
    {
        if (text is null || !VersionPattern().IsMatch(text))
        {
            return null;
        }
        string[] parts = text.Split('.');
        return Version.TryParse(
            string.Join('.', parts.Concat(["0", "0", "0"]).Take(4)),
            out Version? version
        )
            ? version
            : null;
    }

    private static void Verify(Entry entry)
    {
        if (entry is null || !CvePattern().IsMatch(entry.Cve))
        {
            throw Invalid("\"cve\" must look like CVE-2025-69277.");
        }
        Version? introduced = ParseVersion(entry.Introduced);
        Version? corrected = ParseVersion(entry.Fixed);
        if (
            entry.Introduced is not null && introduced is null
            || entry.Fixed is not null && corrected is null
        )
        {
            throw Invalid(
                $"{entry.Cve}: a version is numbers and dots, such as 1.0.20.2, or null."
            );
        }
        if (introduced is not null && introduced >= corrected)
        {
            throw Invalid(
                $"{entry.Cve}: \"introduced\" must be lower than \"fixed\"."
            );
        }
        if (string.IsNullOrWhiteSpace(entry.Summary))
        {
            throw Invalid($"{entry.Cve}: \"summary\" is empty.");
        }
        if (
            entry.Sources.Length == 0
            || !entry.Sources.All(source =>
                Uri.TryCreate(source, UriKind.Absolute, out Uri? link)
                && link.Scheme == Uri.UriSchemeHttps
            )
        )
        {
            throw Invalid($"{entry.Cve}: \"sources\" needs https links.");
        }
    }

    private static InvalidOperationException Invalid(string reason) =>
        new("build/libsodium-advisories.json is not valid: " + reason);

    [GeneratedRegex(@"^CVE-[0-9]{4}-[0-9]{4,}\z")]
    private static partial Regex CvePattern();

    [GeneratedRegex(@"^[0-9]+(\.[0-9]+){1,3}\z")]
    private static partial Regex VersionPattern();

    internal sealed record Entry
    {
        public required string Cve { get; init; }

        public required string Summary { get; init; }

        public required string? Introduced { get; init; }

        public required string? Fixed { get; init; }

        public required string[] Sources { get; init; }

        public bool Covers(Version version) =>
            (Introduced is null || version >= ParseVersion(Introduced))
            && (Fixed is null || version < ParseVersion(Fixed));
    }
}
