using System.Buffers.Text;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Microsoft.OpenApi;
using Scalar.AspNetCore;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace Tasselli.OpenApi;

public static class OpenApiRegistration
{
    public static IServiceCollection AddTasselliOpenApi(
        this IServiceCollection services,
        string title,
        string version = "v1",
        Action<SwaggerGenOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
        {
            options.SwaggerDoc(
                version,
                new OpenApiInfo { Title = title, Version = version }
            );
            configure?.Invoke(options);
        });
        return services;
    }

    public static WebApplication MapTasselliOpenApi(
        this WebApplication app,
        Action<OpenApiEndpointOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        var options = new OpenApiEndpointOptions();
        configure?.Invoke(options);
        options.Validate();
        string? authorizationPolicy = options.AuthorizationPolicy;
        if (
            !app.Environment.IsDevelopment()
            && !options.AllowAnonymous
            && string.IsNullOrWhiteSpace(authorizationPolicy)
        )
        {
            return app;
        }
        WrittenOpenApiDocument[] written = [.. options.Documents];
        List<IEndpointConventionBuilder> endpoints =
            written.Length == 0
                ? [app.MapSwagger(options.DocumentRoutePattern)]
                :
                [
                    .. written.Select(document =>
                        MapWritten(app, document, options.DocumentRoutePattern)
                    ),
                ];
        IEndpointConventionBuilder page = app.MapScalarApiReference(
            options.UiRoutePrefix,
            (scalar, http) => ConfigurePage(scalar, http, options, written)
        );
        OnlyPublished(page, written);
        endpoints.Add(page);
        foreach (IEndpointConventionBuilder endpoint in endpoints)
        {
            if (options.AllowAnonymous)
            {
                endpoint.AllowAnonymous();
            }
            else if (!string.IsNullOrWhiteSpace(authorizationPolicy))
            {
                endpoint.RequireAuthorization(authorizationPolicy!);
            }
        }
        return app;
    }

    // Only a published document has a page of its own: 404 for another name.
    private static void OnlyPublished(
        IEndpointConventionBuilder page,
        WrittenOpenApiDocument[] written
    ) =>
        page.Finally(endpoint =>
        {
            if (endpoint.RequestDelegate is not { } next)
            {
                return;
            }
            endpoint.RequestDelegate = http =>
            {
                if (
                    http.GetRouteValue("documentName") is string name
                    && !(
                        written.Length == 0
                            ? http
                                .RequestServices.GetRequiredService<
                                    IOptions<SwaggerGeneratorOptions>
                                >()
                                .Value.SwaggerDocs.ContainsKey(name)
                            : written.Any(document =>
                                string.Equals(
                                    document.Name,
                                    name,
                                    StringComparison.OrdinalIgnoreCase
                                )
                            )
                    )
                )
                {
                    http.Response.StatusCode = StatusCodes.Status404NotFound;
                    return Task.CompletedTask;
                }
                return next(http);
            };
        });

    private static RouteHandlerBuilder MapWritten(
        WebApplication app,
        WrittenOpenApiDocument document,
        string pattern
    )
    {
        var tag = new EntityTagHeaderValue(document.EntityTag);
        return app.MapMethods(
                document.Route(pattern),
                [HttpMethods.Get, HttpMethods.Head],
                (HttpContext http) =>
                {
                    http.Response.Headers.XContentTypeOptions = "nosniff";
                    return TypedResults.Bytes(
                        document.Content,
                        document.ContentType,
                        entityTag: tag
                    );
                }
            )
            .ExcludeFromDescription();
    }

    private static void ConfigurePage(
        ScalarOptions scalar,
        HttpContext http,
        OpenApiEndpointOptions options,
        WrittenOpenApiDocument[] written
    )
    {
        // The page of one document reads this pattern and not the route given
        // to AddDocument, which only the page of all documents uses.
        string? requested = http.GetRouteValue("documentName") as string;
        scalar.OpenApiRoutePattern = written
            .FirstOrDefault(document =>
                string.Equals(
                    document.Name,
                    requested,
                    StringComparison.OrdinalIgnoreCase
                )
            )
            ?.Route(options.DocumentRoutePattern)
            ?? options.DocumentRoutePattern;
        foreach (WrittenOpenApiDocument document in written)
        {
            scalar.AddDocument(
                document.Name,
                document.Title,
                document.Route(options.DocumentRoutePattern)
            );
        }
        if (!options.TestRequests)
        {
            scalar.HideTestRequestButton = true;
            scalar.HideClientButton = true;
        }
        if (options.IsolatedPage)
        {
            Isolate(scalar, http);
        }
    }

    private static void Isolate(ScalarOptions scalar, HttpContext http)
    {
        string nonce = Base64Url.EncodeToString(
            RandomNumberGenerator.GetBytes(16)
        );
        scalar.DynamicNonce = false;
        scalar.Nonce = nonce;
        scalar.BundleUrl = null;
        scalar.ProxyUrl = null;
        scalar.DefaultFonts = false;
        scalar.Telemetry = false;
        scalar.Agent = new ScalarAgentOptions { Disabled = true };
        scalar.Mcp = new ScalarMcpOptions { Disabled = true };
        scalar.ShowDeveloperTools = DeveloperToolsVisibility.Never;
        scalar.HideClientButton = true;
        // The page writes its styles while it runs, without a nonce.
        http.Response.Headers.ContentSecurityPolicy =
            $"default-src 'none'; script-src 'nonce-{nonce}'; "
            + "style-src 'unsafe-inline'; img-src 'self' data:; "
            + "font-src 'self' data:; connect-src 'self'; base-uri 'none'; "
            + "form-action 'none'; frame-ancestors 'none'";
        http.Response.Headers.CacheControl = "no-store";
        http.Response.Headers.XContentTypeOptions = "nosniff";
    }
}
