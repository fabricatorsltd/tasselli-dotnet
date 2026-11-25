using System.Reflection;
using System.Security.Claims;
using Fabricators.Mcp;
using Fabricators.Mcp.Contracts;

namespace Fabricators.DeveloperMcp;

internal sealed class DeveloperAuthority
    : IMcpCallerBinder,
        IMcpToolAuthorization
{
    public Task<McpCaller> BindAsync(
        ClaimsPrincipal principal,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(
            new McpCaller(
                new ClaimsPrincipal(new ClaimsIdentity("local-stdio")),
                "foundation-developer-docs"
            )
        );
    }

    public Task<bool> AllowsAsync(
        McpCaller caller,
        ToolDescriptor tool,
        CancellationToken cancellationToken
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(
            tool.ReadOnly && tool.Owner == "fabricators.foundation"
        );
    }
}

internal static class DocumentationCatalog
{
    private const string Owner = "fabricators.foundation";
    private static readonly Dictionary<string, string> Documents = Load();

    public static McpToolCatalog Create() =>
        new([
            new TypedMcpTool<SearchInput, SearchHit[]>(
                Owner + ".docs.search",
                Owner,
                "1.0.0",
                "Find Foundation documentation, contracts and integration "
                    + "examples. Query is optional; snippets and result count are bounded.",
                true,
                false,
                [],
                (_, request, _, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    if (
                        request.Query?.Length > 200
                        || request.Limit is < 1 or > 10
                    )
                    {
                        throw new McpDispatchException("Docs.InvalidSearch");
                    }
                    string[] terms = (request.Query ?? "").Split(
                        ' ',
                        StringSplitOptions.RemoveEmptyEntries
                    );
                    SearchHit[] hits =
                    [
                        .. Documents
                            .Where(x =>
                                terms.All(term =>
                                    x.Value.Contains(
                                        term,
                                        StringComparison.OrdinalIgnoreCase
                                    )
                                )
                            )
                            .Take(request.Limit)
                            .Select(x => Snippet(x, terms)),
                    ];
                    return Task.FromResult(hits);
                }
            ),
            new TypedMcpTool<ReadInput, DocumentSlice>(
                Owner + ".docs.read",
                Owner,
                "1.0.0",
                "Read a bounded slice of an embedded Foundation document "
                    + "by its discovered ID. No arbitrary filesystem or network access.",
                true,
                false,
                [],
                (_, request, _, token) =>
                {
                    token.ThrowIfCancellationRequested();
                    if (
                        !Documents.TryGetValue(request.Id, out string? document)
                        || request.Offset < 0
                        || request.Offset > document.Length
                        || request.Limit is < 1 or > 8000
                    )
                    {
                        throw new McpDispatchException("Docs.Unavailable");
                    }
                    int count = Math.Min(
                        request.Limit,
                        document.Length - request.Offset
                    );
                    return Task.FromResult(
                        new DocumentSlice(
                            request.Id,
                            document.Substring(request.Offset, count),
                            request.Offset + count < document.Length
                                ? request.Offset + count
                                : null
                        )
                    );
                }
            ),
        ]);

    private static SearchHit Snippet(
        KeyValuePair<string, string> document,
        string[] terms
    )
    {
        string paragraph = document
            .Value.Split("\n\n")
            .FirstOrDefault(x =>
                terms.All(term =>
                    x.Contains(term, StringComparison.OrdinalIgnoreCase)
                )
            )
            ?? document.Value;
        return new(document.Key, paragraph[..Math.Min(800, paragraph.Length)]);
    }

    private static Dictionary<string, string> Load()
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (
            string id in new[]
            {
                "overview",
                "request-security",
                "integrations",
                "secret-protection",
                "host-compatibility",
            }
        )
        {
            using Stream stream = Assembly
                .GetExecutingAssembly()
                .GetManifestResourceStream("foundation." + id)!;
            using var reader = new StreamReader(stream);
            result[id] = reader
                .ReadToEnd()
                .Replace("\r\n", "\n", StringComparison.Ordinal);
        }
        return result;
    }

    public sealed record SearchInput(string? Query = null, int Limit = 5);

    public sealed record SearchHit(string Id, string Snippet);

    public sealed record ReadInput(string Id, int Offset = 0, int Limit = 4000);

    public sealed record DocumentSlice(string Id, string Text, int? NextOffset);
}
