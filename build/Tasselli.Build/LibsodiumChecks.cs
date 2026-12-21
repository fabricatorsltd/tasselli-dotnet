using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace Tasselli.Build;

// The pinned libsodium against the list of affected versions and, once a
// week, against the latest upstream release and nuget.org package. The
// release scan matches package names with a database that has no advisory for
// this package, so it would stay silent (RFC 0016).
internal static partial class LibsodiumChecks
{
    private const string Upstream = "The latest upstream release";
    private const string Package = "The latest package on nuget.org";
    private const int Attempts = 3;

    private static readonly Uri Releases = new(
        "https://api.github.com/repos/jedisct1/libsodium/releases?per_page=100"
    );

    // Unlike the plain version index, this one says which versions are
    // unlisted.
    private static readonly Uri Packages = new(
        "https://api.nuget.org/v3/registration5-gz-semver2/libsodium/index.json"
    );

    private static readonly JsonSerializerOptions GitHubJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        RespectNullableAnnotations = true,
    };

    private static readonly JsonSerializerOptions NuGetJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        RespectNullableAnnotations = true,
    };

    // The version text of Directory.Packages.props.
    public static string Pin()
    {
        string? pin = (string?)
            XDocument
                .Load(Path.Combine(Program.Root, "Directory.Packages.props"))
                .Descendants("PackageVersion")
                .SingleOrDefault(element =>
                    (string?)element.Attribute("Include") == "libsodium"
                )
                ?.Attribute("Version");
        return LibsodiumAdvisories.ParseVersion(pin) is not null
            ? pin!
            : throw new InvalidOperationException(
                "Directory.Packages.props must pin libsodium to one version, "
                    + $"such as 1.0.22; it has {pin ?? "no libsodium entry"}."
            );
    }

    public static void VerifyList()
    {
        VerifySelf();
        LibsodiumAdvisories.Load();
    }

    public static async Task VerifyPinAsync()
    {
        VerifySelf();
        string pin = Pin();
        List<string> listed = Listed(pin, LibsodiumAdvisories.Load());
        if (listed.Count > 0)
        {
            throw new InvalidOperationException(
                string.Join(Environment.NewLine, listed)
            );
        }
        await Console.Out.WriteLineAsync(
            $"libsodium {pin} is not on the list of affected versions."
        );
    }

    // Leaves the text for the issue in the step output "report", empty when
    // there is nothing to do, and fails when an answer could not be read.
    public static async Task WatchAsync()
    {
        VerifySelf();
        string pin = Pin();
        LibsodiumAdvisories.Entry[] list = LibsodiumAdvisories.Load();
        (string report, bool failed) = Assess(
            pin,
            list,
            await FetchAsync(
                Releases,
                Environment.GetEnvironmentVariable("GH_TOKEN")
            ),
            await FetchAsync(Packages, token: null),
            Console.Error
        );
        await Console.Out.WriteLineAsync(
            report.Length > 0 ? report : $"libsodium {pin} is up to date."
        );
        string? output = Environment.GetEnvironmentVariable("GITHUB_OUTPUT");
        if (!string.IsNullOrEmpty(output))
        {
            string end = "end-" + Guid.NewGuid().ToString("N");
            await File.AppendAllTextAsync(
                output,
                $"report<<{end}\n{report}\n{end}\n"
            );
        }
        if (failed)
        {
            throw new InvalidOperationException(
                "The libsodium check could not be completed."
            );
        }
    }

    // A null answer is one that never came. The report holds only versions
    // that parsed and text from this repository.
    private static (string Report, bool Failed) Assess(
        string pin,
        LibsodiumAdvisories.Entry[] list,
        string? releases,
        string? packages,
        TextWriter log
    )
    {
        List<string> findings = Listed(pin, list);
        Version pinned = LibsodiumAdvisories.ParseVersion(pin)!;
        string? release = Latest(releases, LatestRelease, log);
        string? package = Latest(packages, LatestPackage, log);
        bool packageIsNewer =
            package is not null
            && LibsodiumAdvisories.ParseVersion(package) > pinned;
        if (packageIsNewer)
        {
            findings.Add(
                $"nuget.org has {package}. Move the pin in Directory.Packages.props to it and restore, so the lock files follow."
            );
        }
        if (
            release is not null
            && LibsodiumAdvisories.ParseVersion(release) is Version latest
            && latest > pinned
            && (
                package is null
                || latest > LibsodiumAdvisories.ParseVersion(package)
            )
        )
        {
            findings.Add(
                $"Upstream has released {release}"
                    + (
                        package is null
                            ? "."
                            : ", and nuget.org does not have it yet, so there is no package of it to move to."
                    )
                    + " Read its release notes: if it fixes a flaw, add the affected versions to build/libsodium-advisories.json."
            );
        }
        bool failed = false;
        foreach (
            (string name, string? answer, string? version) in new[]
            {
                (Upstream, releases, release),
                (Package, packages, package),
            }
        )
        {
            if (version is null)
            {
                failed = true;
                findings.Add(
                    name
                        + (
                            answer is null
                                ? " could not be read: no usable answer came."
                                : " could not be read: the answer has an unexpected form."
                        )
                        + " This part of the check did not run."
                );
            }
        }
        if (findings.Count == 0)
        {
            return ("", false);
        }
        // The first line is what a notification shows.
        string[] affected =
        [
            .. list.Where(entry => entry.Covers(pinned))
                .Select(entry => entry.Cve)
                .Distinct(StringComparer.Ordinal),
        ];
        string[] lines =
        [
            affected.Length > 0
                ? $"**The pinned libsodium {pin} is on the list of affected versions: {string.Join(", ", affected)}.**"
                : "The weekly check of the pinned libsodium found something to do.",
            "",
            .. findings.Select(finding => "- " + finding),
            "",
            "| Version | |",
            "| --- | --- |",
            $"| Pinned in Directory.Packages.props | {pin} |",
            $"| {Upstream} | {release ?? "unknown"} |",
            $"| {Package} | {package ?? "unknown"} |",
        ];
        return (string.Join('\n', lines), failed);
    }

    private static List<string> Listed(
        string pin,
        LibsodiumAdvisories.Entry[] list
    ) =>
        [
            .. list.Where(entry =>
                    entry.Covers(LibsodiumAdvisories.ParseVersion(pin)!)
                )
                .Select(entry =>
                    $"The pinned libsodium {pin} is affected by {entry.Cve}, "
                    + (
                        entry.Fixed is null
                            ? "which no version fixes yet"
                            : $"fixed in {entry.Fixed}"
                    )
                    + $". No release can be published with it. Sources: {string.Join(", ", entry.Sources)}"
                ),
        ];

    private static string? Latest(
        string? answer,
        Func<string, string> read,
        TextWriter log
    )
    {
        if (answer is null)
        {
            return null;
        }
        try
        {
            return read(answer);
        }
        catch (Exception error) when (error is JsonException or FormatException)
        {
            log.WriteLine(error.Message);
            return null;
        }
    }

    // Tags are 1.0.23-RELEASE today and were 1.0.16 before. Another form is
    // an error and not skipped: it may be the release that matters.
    private static string LatestRelease(string json) =>
        Newest(
            (JsonSerializer.Deserialize<Release[]>(json, GitHubJson) ?? [])
                .Where(release => !release.Draft && !release.Prerelease)
                .Select(release => ReleaseSuffix().Replace(release.TagName, ""))
        );

    private static string LatestPackage(string json) =>
        Newest(
            (
                JsonSerializer.Deserialize<Registration>(json, NuGetJson)?.Items
                ?? []
            )
                .SelectMany(page => page.Items)
                .Select(item => item.CatalogEntry)
                .Where(entry =>
                    entry.Listed
                    && !entry.Version.Contains('-', StringComparison.Ordinal)
                )
                .Select(entry => entry.Version)
        );

    private static string Newest(IEnumerable<string> versions) =>
        versions.MaxBy(version =>
            LibsodiumAdvisories.ParseVersion(version)
            ?? throw new FormatException("Not a version: " + version)
        ) ?? throw new FormatException("The answer has no version.");

    private static async Task<string?> FetchAsync(Uri address, string? token)
    {
        using var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.All,
            CheckCertificateRevocationList = true,
        };
        using var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(30),
        };
        client.DefaultRequestHeaders.UserAgent.Add(new("dotnet-build", "1.0"));
        // GitHub limits anonymous calls by address, and runners share theirs.
        if (!string.IsNullOrEmpty(token))
        {
            client.DefaultRequestHeaders.Authorization =
                new AuthenticationHeaderValue("Bearer", token);
        }
        for (int attempt = 1; attempt <= Attempts; attempt++)
        {
            try
            {
                return await client.GetStringAsync(address);
            }
            catch (Exception error)
                when (error is HttpRequestException or TaskCanceledException)
            {
                await Console.Error.WriteLineAsync(
                    $"{address.Host}, attempt {attempt}: {error.Message}"
                );
            }
            if (attempt < Attempts)
            {
                await Task.Delay(TimeSpan.FromSeconds(10 * attempt));
            }
        }
        return null;
    }

    private static void VerifySelf()
    {
        LibsodiumAdvisories.Entry[] list = LibsodiumAdvisories.Parse(
            Sample("\"1.0.19\"", "\"1.0.20.2\"")
        );
        string open = Sample("null", "null");
        string same = PackagesSample(("1.0.22", true));
        bool passed =
            // Nothing to do; 1.0.22.0 is 1.0.22.
            Finds("1.0.22", ReleasesSample("1.0.22-RELEASE", "1.0.16"), same)
            && Finds("1.0.22.0", ReleasesSample("1.0.22-RELEASE"), same)
            && Finds(
                "1.0.22",
                ReleasesSample("1.0.22"),
                PackagesSample(
                    ("1.0.22", true),
                    ("1.0.23", false),
                    ("1.0.24-preview-01", true)
                )
            )
            // Behind upstream, nuget.org or both; numbers, not text, compare.
            && Finds(
                "1.0.22",
                ReleasesSample("1.0.23-RELEASE", "1.0.22-RELEASE"),
                same,
                "nuget.org does not have it yet"
            )
            && Finds(
                "1.0.22",
                ReleasesSample("1.0.22-RELEASE"),
                PackagesSample(("1.0.22", true), ("1.0.22.1", true)),
                "nuget.org has 1.0.22.1."
            )
            && Finds(
                "1.0.9",
                ReleasesSample("1.0.10"),
                PackagesSample(("1.0.9", true), ("1.0.10", true)),
                "nuget.org has 1.0.10."
            )
            // Listed, with both ends of the range.
            && Listed("1.0.19", list).Count == 1
            && Listed("1.0.20.1", list).Count == 1
            && Listed("1.0.18.4", list).Count == 0
            && Listed("1.0.20.2", list).Count == 0
            && Listed("9.0.0", LibsodiumAdvisories.Parse(open)).Count == 1
            && Assess("1.0.19", list, null, same, TextWriter.Null)
                .Report.StartsWith(
                    "**The pinned libsodium 1.0.19 is on the list of affected versions: CVE-2020-0001.**\n",
                    StringComparison.Ordinal
                )
            // No answer, or another form: the rest is still reported.
            && Finds("1.0.22", null, same, "no usable answer")
            && Finds(
                "1.0.22",
                null,
                PackagesSample(("1.0.23", true)),
                "no usable answer",
                "nuget.org has 1.0.23."
            )
            && Finds(
                "1.0.22",
                ReleasesSample("1.0.23-RELEASE"),
                "{}",
                "unexpected form",
                "Upstream has released 1.0.23."
            )
            && new[]
            {
                "",
                "<html>",
                "null",
                "[]",
                "[{}]",
                "{\"message\":\"rate limit\"}",
                ReleasesSample("1.0.24-$(id)"),
            }.All(answer => Finds("1.0.22", answer, same, "unexpected form"))
            && new[]
            {
                "[]",
                "{",
                open.Replace(
                    "CVE-2020-0001",
                    "2020-0001",
                    StringComparison.Ordinal
                ),
                open.Replace("https:", "http:", StringComparison.Ordinal),
                open.Replace(
                    "\"fixed\":null",
                    "\"fixd\":null",
                    StringComparison.Ordinal
                ),
                open.Replace(",\"fixed\":null", "", StringComparison.Ordinal),
                Sample("\"1.0.20\"", "\"1.0.20.0\""),
                Sample("null", "\"1.0.20-stable\""),
                $"[{open[1..^1]},{open[1..^1]}]",
            }.All(Refuses);
        if (!passed)
        {
            throw new InvalidOperationException("libsodium self-check failed.");
        }

        bool Finds(
            string pin,
            string? releases,
            string? packages,
            params string[] texts
        )
        {
            (string report, bool failed) = Assess(
                pin,
                list,
                releases,
                packages,
                TextWriter.Null
            );
            return texts.Length == 0
                ? report.Length == 0 && !failed
                : texts.All(text =>
                    report.Contains(text, StringComparison.Ordinal)
                )
                    && failed
                        == report.Contains(
                            "did not run",
                            StringComparison.Ordinal
                        );
        }
    }

    private static bool Refuses(string json)
    {
        try
        {
            LibsodiumAdvisories.Parse(json);
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static string Sample(string introduced, string corrected) =>
        "[{\"cve\":\"CVE-2020-0001\",\"summary\":\"Sample.\",\"introduced\":"
        + introduced
        + ",\"fixed\":"
        + corrected
        + ",\"sources\":[\"https://example.org/\"]}]";

    private static string ReleasesSample(params string[] tags) =>
        JsonSerializer.Serialize(
            tags.Select(tag => new Release
                {
                    TagName = tag,
                    Draft = false,
                    Prerelease = false,
                })
                .Append(
                    new Release
                    {
                        TagName = "2.0.0-beta",
                        Draft = false,
                        Prerelease = true,
                    }
                ),
            GitHubJson
        );

    private static string PackagesSample(
        params (string Version, bool Listed)[] versions
    ) =>
        JsonSerializer.Serialize(
            new Registration
            {
                Items =
                [
                    new RegistrationPage
                    {
                        Items =
                        [
                            .. versions.Select(item => new RegistrationItem
                            {
                                CatalogEntry = new CatalogEntry
                                {
                                    Version = item.Version,
                                    Listed = item.Listed,
                                },
                            }),
                        ],
                    },
                ],
            },
            NuGetJson
        );

    [GeneratedRegex(@"-(RELEASE|FINAL)\z")]
    private static partial Regex ReleaseSuffix();

    private sealed record Release
    {
        public required string TagName { get; init; }

        public required bool Draft { get; init; }

        public required bool Prerelease { get; init; }
    }

    private sealed record Registration
    {
        public required RegistrationPage[] Items { get; init; }
    }

    // A long history has pages without items, which is another form here.
    private sealed record RegistrationPage
    {
        public required RegistrationItem[] Items { get; init; }
    }

    private sealed record RegistrationItem
    {
        public required CatalogEntry CatalogEntry { get; init; }
    }

    private sealed record CatalogEntry
    {
        public required string Version { get; init; }

        public required bool Listed { get; init; }
    }
}
