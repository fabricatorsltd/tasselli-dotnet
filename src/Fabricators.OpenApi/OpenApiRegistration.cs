using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.OpenApi.Models;
using Scalar.AspNetCore;

namespace Fabricators.OpenApi;

public static class OpenApiRegistration
{
    public static IServiceCollection AddFabricatorsOpenApi(
        this IServiceCollection services,
        string title,
        string version = "v1"
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrWhiteSpace(title);
        ArgumentException.ThrowIfNullOrWhiteSpace(version);
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
            options.SwaggerDoc(
                version,
                new OpenApiInfo { Title = title, Version = version }
            )
        );
        return services;
    }

    public static WebApplication MapFabricatorsOpenApi(
        this WebApplication app,
        string? authorizationPolicy = null
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        if (
            !app.Environment.IsDevelopment()
            && string.IsNullOrWhiteSpace(authorizationPolicy)
        )
        {
            return app;
        }
        IEndpointConventionBuilder document = app.MapSwagger(
            "/openapi/{documentName}.json"
        );
        IEndpointConventionBuilder ui = app.MapScalarApiReference(options =>
            options.WithOpenApiRoutePattern("/openapi/{documentName}.json")
        );
        if (!app.Environment.IsDevelopment())
        {
            document.RequireAuthorization(authorizationPolicy!);
            ui.RequireAuthorization(authorizationPolicy!);
        }
        return app;
    }
}
