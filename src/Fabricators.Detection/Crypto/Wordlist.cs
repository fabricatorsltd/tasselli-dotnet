using System.Collections.Immutable;

namespace Fabricators.Detection.Crypto;

// The packaged dictionary of crackable decoy passwords: common English
// words, 4 to 10 lowercase ASCII letters, one per line. The list was
// written for this package (no third-party list, so no license terms) and
// words that are common given names were removed. Loaded once from the
// embedded resource.
internal static class Wordlist
{
    public const string ResourceName = "Fabricators.Detection.decoy-words.txt";

    private static readonly Lazy<ImmutableArray<string>> Loaded = new(Load);

    public static ImmutableArray<string> Words => Loaded.Value;

    private static ImmutableArray<string> Load()
    {
        using Stream stream =
            typeof(Wordlist).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException(
                "The decoy wordlist is missing."
            );
        using var reader = new StreamReader(stream);
        ImmutableArray<string>.Builder words =
            ImmutableArray.CreateBuilder<string>();
        while (reader.ReadLine() is { } line)
        {
            if (
                line.Length is < 4 or > 10
                || !line.All(char.IsAsciiLetterLower)
            )
            {
                throw new InvalidOperationException(
                    "The decoy wordlist is malformed."
                );
            }
            words.Add(line);
        }
        return words.ToImmutable();
    }
}
