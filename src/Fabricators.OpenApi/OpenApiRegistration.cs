using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.OpenApi;
using Scalar.AspNetCore;
using Swashbuckle.AspNetCore.SwaggerGen;

namespace Fabricators.OpenApi;

public static class OpenApiRegistration
{
    public static IServiceCollection AddFabricatorsOpenApi(
        this IServiceCollection services,
        string title,
        string version = "v1"
    ) => services.AddFoundationOpenApi(title, version);

    public static IServiceCollection AddFoundationOpenApi(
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

    public static WebApplication MapFabricatorsOpenApi(
        this WebApplication app,
        string? authorizationPolicy = null
    ) =>
        app.MapFoundationOpenApi(options =>
            options.AuthorizationPolicy = authorizationPolicy
        );

    public static WebApplication MapFoundationOpenApi(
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
            && string.IsNullOrWhiteSpace(authorizationPolicy)
        )
        {
            return app;
        }
        IEndpointConventionBuilder document = app.MapSwagger(
            options.DocumentRoutePattern
        );
        IEndpointConventionBuilder ui = app.MapScalarApiReference(
            options.UiRoutePrefix,
            scalar =>
                scalar.WithOpenApiRoutePattern(options.DocumentRoutePattern)
        );
        if (!string.IsNullOrWhiteSpace(authorizationPolicy))
        {
            document.RequireAuthorization(authorizationPolicy!);
            ui.RequireAuthorization(authorizationPolicy!);
        }
        return app;
    }
}
