using Microsoft.AspNetCore.Routing.Patterns;

namespace Tasselli.OpenApi;

public sealed class OpenApiEndpointOptions
{
    internal const string NameParameter = "{documentName}";

    public string DocumentRoutePattern { get; set; } =
        "/openapi/{documentName}.json";
    public string UiRoutePrefix { get; set; } = "/scalar";
    public string? AuthorizationPolicy { get; set; }

    /// <summary>
    /// Publishes the documents and the page to everybody, in every environment:
    /// their endpoints allow anonymous access, also under a fallback policy.
    /// Together with AuthorizationPolicy it throws ArgumentException. Off by
    /// default.
    /// </summary>
    public bool AllowAnonymous { get; set; }

    /// <summary>
    /// Documents written by hand. With one or more, the page shows only these
    /// and the generated document is not published. Names are unique whatever
    /// their case.
    /// </summary>
    public IList<WrittenOpenApiDocument> Documents { get; } = [];

    /// <summary>
    /// Keeps the page to its own origin: no remote fonts, telemetry, assistant
    /// or link to the hosted client, and a Content-Security-Policy with a nonce
    /// for each response. Test requests then reach only this origin. Off by
    /// default.
    /// </summary>
    public bool IsolatedPage { get; set; }

    /// <summary>
    /// False hides the test requests on the page. It changes the page only: the
    /// API accepts the same requests. True by default.
    /// </summary>
    public bool TestRequests { get; set; } = true;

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
        if (AllowAnonymous && !string.IsNullOrWhiteSpace(AuthorizationPolicy))
        {
            throw new ArgumentException(
                "OpenAPI endpoints take AllowAnonymous or an AuthorizationPolicy, not both."
            );
        }
        ValidateDocuments();
    }

    private void ValidateDocuments()
    {
        if (Documents.Count == 0)
        {
            return;
        }
        if (
            !DocumentRoutePattern.Contains(
                NameParameter,
                StringComparison.Ordinal
            )
        )
        {
            throw new ArgumentException(
                "Written OpenAPI documents need a DocumentRoutePattern with a plain {documentName}."
            );
        }
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (
            Documents.Any(document =>
                document is null || !names.Add(document.Name)
            )
        )
        {
            throw new ArgumentException(
                "Written OpenAPI documents need different names."
            );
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
