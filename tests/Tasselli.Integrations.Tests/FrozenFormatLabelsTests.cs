namespace Tasselli.Integrations.Tests;

// Labels and values that predate the Tasselli rename and stay byte for byte.
// Bucket A feeds key derivation, hashes or purposes of stored data; bucket B1
// is stored or in flight. The test counts each quoted literal in non-comment
// source lines, so it holds across file moves and namespace renames, and it
// names no product type, so a rename pass never rewrites both sides.
[Trait("Platform", "true")]
public sealed class FrozenFormatLabelsTests
{
    private static readonly string[] Roots = ["src", "tools"];

    [Theory]
    [InlineData("fab-audit/1/", 1)]
    [InlineData("fab-audit/1/client", 1)]
    [InlineData("fab-detect/1/seal", 1)]
    [InlineData("fab-detect/1/tag", 1)]
    [InlineData("fab-detect/1/dedup", 1)]
    [InlineData("fab-decoy/1", 1)]
    [InlineData("fab-decoy/1/registry", 1)]
    [InlineData("fab-decoy/1/shard", 1)]
    [InlineData("fab-decoy/1/key-id", 1)]
    [InlineData("fab-decoy/1/values", 1)]
    [InlineData("fab-decoy/1/crackable", 1)]
    [InlineData("fab-decoy-escrow/1", 1)]
    [InlineData("fab-decoy-escrow/1/p256", 1)]
    [InlineData("fab-decoy-escrow/1/header", 1)]
    [InlineData("fab-decoy-escrow/1/payload", 1)]
    [InlineData("foundation.secrets.v1", 1)]
    [InlineData("fabricators.strong-authentication.v1", 1)]
    [InlineData("fabricators.audit", 1)]
    [InlineData("fabricators:audit", 1)]
    [InlineData("foundation.", 1)]
    public void FormatLabelsAreUnchanged(string literal, int count)
    {
        Assert.Equal(count, Occurrences(literal));
    }

    [Theory]
    [InlineData("foundation.email-link", 1)]
    [InlineData("foundation.password-reset", 2)]
    [InlineData("foundation.password-reset.staff.", 1)]
    [InlineData("foundation.password-reset.staff", 1)]
    [InlineData("foundation.drill", 1)]
    [InlineData("foundation.oidc-registration", 1)]
    [InlineData("foundation:", 1)]
    [InlineData("foundation.oidc.native.v1", 1)]
    [InlineData("Foundation.ExternalLogin.State", 1)]
    [InlineData("fab-drill/1", 1)]
    [InlineData("fabricators", 1)]
    [InlineData("fabricators:", 1)]
    public void StoredValuesAreUnchanged(string literal, int count)
    {
        Assert.Equal(count, Occurrences(literal));
    }

    private static int Occurrences(string literal)
    {
        string quoted = "\"" + literal + "\"";
        string root = FindRoot();
        return Roots
            .SelectMany(folder =>
                Directory.EnumerateFiles(
                    Path.Combine(root, folder),
                    "*.cs",
                    SearchOption.AllDirectories
                )
            )
            .Where(path =>
                !Path.GetRelativePath(root, path)
                    .Split(Path.DirectorySeparatorChar)
                    .Any(part => part is "bin" or "obj")
            )
            .SelectMany(File.ReadLines)
            .Where(line =>
                !line.TrimStart().StartsWith("//", StringComparison.Ordinal)
            )
            .Sum(line => line.Split(quoted).Length - 1);
    }

    private static string FindRoot()
    {
        for (
            var directory = new DirectoryInfo(AppContext.BaseDirectory);
            directory is not null;
            directory = directory.Parent
        )
        {
            if (
                File.Exists(Path.Combine(directory.FullName, "global.json"))
                && Directory.Exists(Path.Combine(directory.FullName, "src"))
            )
            {
                return directory.FullName;
            }
        }
        throw new InvalidOperationException("Checkout root required.");
    }
}
