using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Tasselli.Notifications.Cldr.Tool;

// Regenerates the CLDR cardinal plural table of the notification formatter and
// the integer samples its tests check, from one pinned cldr-json release.
//
//   dotnet run --project tools/Tasselli.Notifications.Cldr.Tool
//   dotnet run --project tools/Tasselli.Notifications.Cldr.Tool -- --check
//
// To move to another CLDR release, change Release and Sha256 together and
// regenerate; a download or a --source file that does not match Sha256 is
// refused. The output is byte-identical on every run for the same source.
// --check is manual: run it after editing the tool or a generated file; no
// test or CI step does.
internal static class Program
{
    private const string Release = "49.0.0";
    private const string Sha256 =
        "166cc4c4d7f45a3888c781e4e48974aab40f50bd42e592eacdcc79419f280353";
    private const string RulesPath =
        "src/Tasselli.Application/Notifications/InboxCldrPlurals.g.cs";
    private const string SamplesPath =
        "tests/Tasselli.Tests/Notifications/CldrPluralSamples.g.cs";
    private const string Usage =
        "Usage: Tasselli.Notifications.Cldr.Tool [--source <plurals.json>] [--check]";

    private static readonly string[] Languages =
    [
        "ar",
        "cs",
        "de",
        "en",
        "es",
        "fr",
        "hr",
        "it",
        "nl",
        "pl",
        "pt",
        "ro",
        "ru",
        "sk",
        "sl",
        "uk",
    ];

    private static string SourceUrl { get; } =
        "https://raw.githubusercontent.com/unicode-org/cldr-json/"
        + Release
        + "/cldr-json/cldr-core/supplemental/plurals.json";

    public static async Task<int> Main(string[] args)
    {
        string? source = null;
        bool check = false;
        for (int index = 0; index < args.Length; index++)
        {
            if (args[index] == "--check")
            {
                check = true;
            }
            else if (args[index] == "--source" && index + 1 < args.Length)
            {
                source = args[++index];
            }
            else
            {
                await Console.Error.WriteLineAsync(Usage);
                return 2;
            }
        }
        try
        {
            byte[] bytes = source is null
                ? await Download()
                : await File.ReadAllBytesAsync(source);
            string actual = Convert.ToHexStringLower(SHA256.HashData(bytes));
            if (actual != Sha256)
            {
                await Console.Error.WriteLineAsync(
                    $"plurals.json does not match the pinned SHA-256 for release {Release} (got {actual})."
                );
                return 1;
            }
            Dictionary<string, List<PluralRule>> rules = Read(bytes);
            string root = FindRoot();
            var outputs = new (string Path, string Text)[]
            {
                (RulesPath, Emitter.Rules(rules, Release, SourceUrl, Sha256)),
                (SamplesPath, Emitter.Samples(rules)),
            };
            foreach ((string path, string text) in outputs)
            {
                string full = Path.Combine(root, path);
                if (check)
                {
                    if (
                        !File.Exists(full)
                        || await File.ReadAllTextAsync(full) != text
                    )
                    {
                        await Console.Error.WriteLineAsync(
                            $"{path} is out of date; regenerate it."
                        );
                        return 1;
                    }
                }
                else
                {
                    Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                    await File.WriteAllTextAsync(
                        full,
                        text,
                        new UTF8Encoding(false)
                    );
                    await Console.Out.WriteLineAsync($"wrote {path}");
                }
            }
            return 0;
        }
        catch (Exception exception)
            when (exception
                    is HttpRequestException
                        or IOException
                        or InvalidDataException
                        or JsonException
            )
        {
            await Console.Error.WriteLineAsync(
                $"{exception.Message} Download plurals.json from {SourceUrl} and pass it with --source."
            );
            return 1;
        }
    }

    private static async Task<byte[]> Download()
    {
        using var client = new HttpClient
        {
            Timeout = TimeSpan.FromSeconds(60),
        };
        return await client.GetByteArrayAsync(new Uri(SourceUrl));
    }

    private static Dictionary<string, List<PluralRule>> Read(byte[] bytes)
    {
        using var document = JsonDocument.Parse(bytes);
        JsonElement cardinal = document
            .RootElement.GetProperty("supplemental")
            .GetProperty("plurals-type-cardinal");
        var result = new Dictionary<string, List<PluralRule>>(
            StringComparer.Ordinal
        );
        foreach (string language in Languages)
        {
            if (!cardinal.TryGetProperty(language, out _))
            {
                throw new InvalidDataException(
                    $"CLDR has no cardinal rules for {language}."
                );
            }
        }
        // A shipped language plus every regional rule CLDR defines for it
        // (pt-PT), so a region never silently takes its parent's rule.
        foreach (JsonProperty entry in cardinal.EnumerateObject())
        {
            if (!Languages.Contains(entry.Name.Split('-')[0]))
            {
                continue;
            }
            var list = new List<PluralRule>();
            foreach (JsonProperty property in entry.Value.EnumerateObject())
            {
                const string Prefix = "pluralRule-count-";
                list.Add(
                    PluralRule.Parse(
                        property.Name[Prefix.Length..],
                        property.Value.GetString()!
                    )
                );
            }
            result[entry.Name] = list;
        }
        return result;
    }

    private static string FindRoot()
    {
        for (
            var directory = new DirectoryInfo(Directory.GetCurrentDirectory());
            directory is not null;
            directory = directory.Parent
        )
        {
            if (File.Exists(Path.Combine(directory.FullName, "Tasselli.slnx")))
            {
                return directory.FullName;
            }
        }
        throw new InvalidDataException(
            "Run the tool from inside the repository."
        );
    }
}
