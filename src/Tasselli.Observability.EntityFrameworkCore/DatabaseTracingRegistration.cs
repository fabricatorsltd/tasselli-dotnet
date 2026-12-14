using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Observability.EntityFrameworkCore;

/// <summary>
/// Adds the DatabaseActivityInterceptor to host contexts.
/// </summary>
public static class DatabaseTracingRegistration
{
    // One instance, so EF Core keeps one internal service provider per
    // context configuration.
    private static readonly DatabaseActivityInterceptor Interceptor = new();

    /// <summary>
    /// Records a Tasselli.Database span for each command of
    /// TContext. Call it for every host context whose
    /// database work should appear in traces.
    /// </summary>
    public static IServiceCollection AddTasselliDatabaseTracing<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.ConfigureDbContext<TContext>(options =>
            options.UseTasselliDatabaseTracing()
        );
        return services;
    }

    /// <summary>
    /// Adds the database span interceptor to options built by hand, such as
    /// a context factory.
    /// </summary>
    public static DbContextOptionsBuilder UseTasselliDatabaseTracing(
        this DbContextOptionsBuilder builder
    )
    {
        ArgumentNullException.ThrowIfNull(builder);
        // A second interceptor would record a second span per command.
        bool present =
            builder
                .Options.FindExtension<CoreOptionsExtension>()
                ?.Interceptors?.OfType<DatabaseActivityInterceptor>()
                .Any() == true;
        return present ? builder : builder.AddInterceptors(Interceptor);
    }
}
