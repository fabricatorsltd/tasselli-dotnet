using Microsoft.AspNetCore.Routing.Patterns;

namespace Fabricators.OpenApi;

public sealed class OpenApiEndpointOptions
{
    public string DocumentRoutePattern { get; set; } =
        "/openapi/{documentName}.json";
    public string UiRoutePrefix { get; set; } = "/scalar";
    public string? AuthorizationPolicy { get; set; }

    internal void Validate()
    {
        if (!ValidPath(DocumentRoutePattern) || !ValidPath(UiRoutePrefix))
        {
            throw new ArgumentException("Invalid OpenAPI endpoint path.");
        }
        RoutePattern document = RoutePatternFactory.Parse(DocumentRoutePattern);
        RoutePattern ui = RoutePatternFactory.Parse(UiRoutePrefix);
        if (
            document.Parameters.Count != 1
            || document.Parameters[0].Name != "documentName"
            || document.Parameters[0].IsOptional
            || document.Parameters[0].IsCatchAll
            || document.Parameters[0].Default is not null
            || ui.Parameters.Count != 0
        )
        {
            throw new ArgumentException("Invalid OpenAPI route parameters.");
        }
    }

    private static bool ValidPath(string? value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length is > 1 and <= 256
        && value.StartsWith('/')
        && !value.Contains("//", StringComparison.Ordinal)
        && !value.Any(character =>
            char.IsWhiteSpace(character)
            || char.IsControl(character)
            || character is '?' or '#' or '\\'
        );
}
