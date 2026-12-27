using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Tasselli.OpenApi;

/// <summary>
/// An OpenAPI document written by hand, served byte for byte: nothing parses,
/// checks or rewrites it. The name is part of its address. The page that lists
/// every document shows Title, or the name without one.
/// </summary>
public sealed partial class WrittenOpenApiDocument
{
    public string Name { get; }

    public string? Title { get; }

    internal byte[] Content { get; }

    internal string ContentType =>
        Yaml ? "application/yaml" : "application/json";

    internal string EntityTag { get; }

    private bool Yaml { get; }

    private WrittenOpenApiDocument(
        string name,
        ReadOnlySpan<byte> content,
        string? title,
        bool yaml
    )
    {
        ArgumentNullException.ThrowIfNull(name);
        if (!ValidName().IsMatch(name))
        {
            throw new ArgumentException(
                "An OpenAPI document name has 1 to 64 ASCII letters, digits, '.', '_' or '-', and starts with a letter or digit.",
                nameof(name)
            );
        }
        if (content.IsEmpty)
        {
            throw new ArgumentException(
                "An OpenAPI document needs its content.",
                nameof(content)
            );
        }
        Name = name;
        Title = title;
        Content = content.ToArray();
        Yaml = yaml;
        EntityTag =
            "\"" + Convert.ToHexStringLower(SHA256.HashData(content)) + "\"";
    }

    /// <summary>
    /// A document in JSON, in UTF-8.
    /// </summary>
    public static WrittenOpenApiDocument FromJson(
        string name,
        ReadOnlySpan<byte> content,
        string? title = null
    ) => new(name, content, title, yaml: false);

    /// <summary>
    /// A document in YAML, in UTF-8. When DocumentRoutePattern ends in .json,
    /// its address ends in .yaml.
    /// </summary>
    public static WrittenOpenApiDocument FromYaml(
        string name,
        ReadOnlySpan<byte> content,
        string? title = null
    ) => new(name, content, title, yaml: true);

    internal string Route(string pattern)
    {
        string route = pattern.Replace(
            OpenApiEndpointOptions.NameParameter,
            Name,
            StringComparison.Ordinal
        );
        return Yaml && route.EndsWith(".json", StringComparison.Ordinal)
            ? route[..^".json".Length] + ".yaml"
            : route;
    }

    [GeneratedRegex(@"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z")]
    private static partial Regex ValidName();
}
