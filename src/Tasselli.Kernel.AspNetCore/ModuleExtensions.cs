using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Fabricators.Kernel.AspNetCore;

public static class ModuleExtensions
{
    /// <summary>
    /// Sorts the modules with <see cref="ModuleOrder.Sort"/>, registers each as an
    /// <see cref="IModule"/> singleton in that order and runs its
    /// <see cref="IModule.ConfigureServices"/>. Modules added by an earlier call
    /// take part in the check, so a later call may depend on them and a repeated
    /// module fails as a duplicate. Fails before any registration when the set is
    /// invalid.
    /// </summary>
    public static IServiceCollection AddModules(
        this IServiceCollection services,
        IConfiguration configuration,
        params IModule[] modules
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(modules);
        IModule[] registered =
        [
            .. services
                .Where(x =>
                    x.ServiceType == typeof(IModule) && !x.IsKeyedService
                )
                .Select(x => x.ImplementationInstance)
                .OfType<IModule>(),
        ];
        HashSet<IModule> existing = new(
            registered,
            ReferenceEqualityComparer.Instance
        );
        foreach (
            IModule module in ModuleOrder.Sort([.. registered, .. modules])
        )
        {
            if (existing.Contains(module))
            {
                continue;
            }

            services.AddSingleton(module);
            module.ConfigureServices(services, configuration);
        }

        services.TryAddSingleton(provider => new ModuleCatalog(
            provider.GetServices<IModule>()
        ));

        return services;
    }

    /// <summary>
    /// Maps the endpoints of every registered <see cref="IModule"/>, in
    /// dependency order.
    /// </summary>
    public static TBuilder MapModules<TBuilder>(this TBuilder builder)
        where TBuilder : IEndpointRouteBuilder
    {
        ArgumentNullException.ThrowIfNull(builder);
        IReadOnlyList<IModule> modules = builder
            .ServiceProvider.GetService<ModuleCatalog>()
            ?.Modules
            ?? ModuleOrder.Sort(builder.ServiceProvider.GetServices<IModule>());
        foreach (IModule module in modules)
        {
            module.MapEndpoints(builder);
        }

        return builder;
    }
}

internal sealed class ModuleCatalog(IEnumerable<IModule> modules)
{
    public IReadOnlyList<IModule> Modules { get; } = ModuleOrder.Sort(modules);
}
