using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Tasselli.Recovery;

/// <summary>Registers the file check.</summary>
public static class FileCheckRegistration
{
    /// <summary>
    /// Adds IFileCheck over the references and the storage of the product, both
    /// scoped unless they are registered already. There is one pair: a later
    /// call replaces it. It starts nothing; the host resolves IFileCheck in a
    /// scope and runs it. The host does not start with a negative GracePeriod
    /// or a Parallelism below 1.
    /// </summary>
    public static IServiceCollection AddTasselliFileCheck<
        TReferences,
        TInventory
    >(
        this IServiceCollection services,
        Action<FileCheckOptions>? configure = null
    )
        where TReferences : class, IFileReferences
        where TInventory : class, IFileInventory
    {
        ArgumentNullException.ThrowIfNull(services);
        OptionsBuilder<FileCheckOptions> options = services
            .AddOptions<FileCheckOptions>()
            .Validate(
                value => value.GracePeriod >= TimeSpan.Zero,
                "FileCheckOptions.GracePeriod cannot be negative."
            )
            .Validate(
                value => value.Parallelism >= 1,
                "FileCheckOptions.Parallelism must be 1 or more."
            )
            .ValidateOnStart();
        if (configure is not null)
        {
            options.Configure(configure);
        }
        services.TryAddScoped<TReferences>();
        services.TryAddScoped<TInventory>();
        services.AddScoped<IFileCheck>(provider => new FileCheck(
            provider.GetRequiredService<TReferences>(),
            provider.GetRequiredService<TInventory>(),
            provider.GetRequiredService<IOptions<FileCheckOptions>>(),
            provider.GetService<TimeProvider>() ?? TimeProvider.System
        ));
        return services;
    }
}
