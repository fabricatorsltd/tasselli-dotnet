using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Tasselli.Application.Search;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Infrastructure.Search;

public static class SearchRegistration
{
    /// <summary>
    /// Registers ISearch, the options (checked at start and kept as a
    /// validated snapshot that follows a reload), the bulkheads and breakers
    /// of the providers and the start check. Adds TimeProvider.System unless
    /// one is registered. The host also registers AddTasselliAuthorization,
    /// its providers and, optionally, interpreters, scope initializers and an
    /// ISearchProviderAvailability (scoped). A host that calls nothing here
    /// sees no change.
    /// </summary>
    public static IServiceCollection AddTasselliSearch(
        this IServiceCollection services,
        Action<SearchOptions>? configure = null
    )
    {
        ArgumentNullException.ThrowIfNull(services);
        // No IValidateOptions and no ValidateOnStart: the snapshot validates
        // every value itself, so an invalid reload cannot throw into the
        // configuration reload.
        services
            .AddOptions<SearchOptions>()
            .Configure(o => configure?.Invoke(o));
        services.TryAddSingleton(TimeProvider.System);
        _ = SearchCatalog.For(services);
        services.TryAddSingleton<SearchOptionsSnapshot>();
        services.TryAddSingleton<ISearchOptionsSnapshot>(provider =>
            provider.GetRequiredService<SearchOptionsSnapshot>()
        );
        services.TryAddSingleton<SearchGuards>();
        services.TryAddScoped<SearchService>();
        services.TryAddScoped<ISearch>(provider =>
            provider.GetRequiredService<SearchService>()
        );
        services.TryAddScoped<ISearchWithOptions>(provider =>
            provider.GetRequiredService<SearchService>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, SearchStartCheck>()
        );
        return services;
    }

    /// <summary>
    /// Adds a provider to the catalog and registers it as scoped. The
    /// descriptor is given here, so the catalog is known without resolving a
    /// provider; SearchStartCheck checks it.
    /// </summary>
    public static IServiceCollection AddTasselliSearchProvider<TProvider>(
        this IServiceCollection services,
        SearchProviderDescriptor descriptor
    )
        where TProvider : class, ISearchProvider
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(descriptor);
        var catalog = SearchCatalog.For(services);
        catalog.Providers.Add(
            new SearchProviderEntry(
                descriptor,
                typeof(TProvider),
                catalog.Providers.Count
            )
        );
        services.TryAddScoped<TProvider>();
        return services;
    }

    /// <summary>Registers an interpreter as a singleton.</summary>
    public static IServiceCollection AddTasselliSearchInterpreter<TInterpreter>(
        this IServiceCollection services
    )
        where TInterpreter : class, ISearchInterpreter
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddSingleton<ISearchInterpreter, TInterpreter>();
        return services;
    }
}

// Runs before every hosted service starts, so a bad catalog fails the start
// instead of the first search. It also builds the options snapshot from the
// value it validates.
internal sealed class SearchStartCheck(
    IServiceProvider services,
    SearchCatalog catalog,
    SearchOptionsSnapshot snapshot,
    IEnumerable<ISearchInterpreter> interpreters,
    IOptionsFactory<SearchOptions> factory
) : IHostedLifecycleService
{
    public Task StartingAsync(CancellationToken cancellationToken)
    {
        IServiceProviderIsService known =
            services.GetRequiredService<IServiceProviderIsService>();
        // PermissionChecker is scoped: it is only asked about, never resolved.
        if (
            !known.IsService(typeof(PermissionCatalog))
            || !known.IsService(typeof(PermissionChecker))
        )
        {
            throw new InvalidOperationException(
                "Search needs AddTasselliAuthorization."
            );
        }
        PermissionCatalog permissions =
            services.GetRequiredService<PermissionCatalog>();
        List<SearchProviderEntry> providers = catalog.Providers;
        if (providers.Count > SearchKeys.MaximumProviders)
        {
            throw Invalid("more than 32 providers");
        }
        HashSet<string> ids = new(StringComparer.Ordinal);
        foreach (
            SearchProviderDescriptor descriptor in providers.Select(entry =>
                entry.Descriptor
            )
        )
        {
            CheckDescriptor(descriptor, permissions);
            if (!ids.Add(descriptor.Id))
            {
                throw Invalid("a provider id appears twice");
            }
        }
        ISearchInterpreter[] registered = [.. interpreters];
        if (registered.Length > SearchKeys.MaximumInterpreters)
        {
            throw Invalid("more than 16 interpreters");
        }
        HashSet<string> interpreterIds = new(StringComparer.Ordinal);
        foreach (ISearchInterpreter interpreter in registered)
        {
            if (
                !SearchKeys.IsCatalogId(interpreter.Id)
                || !interpreterIds.Add(interpreter.Id)
            )
            {
                throw Invalid("an interpreter id is invalid or appears twice");
            }
        }
        SearchOptions start = factory.Create(Options.DefaultName);
        IReadOnlyList<string> invalid = SearchOptionsValidator.Invalid(start);
        if (invalid.Count > 0)
        {
            throw Invalid("invalid options: " + string.Join(", ", invalid));
        }
        if (start.Weights.Keys.Any(key => !ids.Contains(key)))
        {
            throw Invalid("a Weights key is not a registered provider id");
        }
        if (start.ProviderTimeouts.Keys.Any(key => !ids.Contains(key)))
        {
            throw Invalid(
                "a ProviderTimeouts key is not a registered provider id"
            );
        }
        snapshot.Begin(start);
        return Task.CompletedTask;
    }

    public Task StartAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StartedAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppingAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StopAsync(CancellationToken cancellationToken) =>
        Task.CompletedTask;

    public Task StoppedAsync(CancellationToken cancellationToken)
    {
        snapshot.Dispose();
        return Task.CompletedTask;
    }

    private static void CheckDescriptor(
        SearchProviderDescriptor descriptor,
        PermissionCatalog permissions
    )
    {
        if (!SearchKeys.IsCatalogId(descriptor.Id))
        {
            throw Invalid("a provider id is invalid");
        }
        if (
            descriptor.Permissions.IsDefaultOrEmpty
            || descriptor.Permissions.Length
                > SearchKeys.MaximumPermissionsPerProvider
        )
        {
            throw Invalid("a provider declares no permission or more than 8");
        }
        // PermissionChecker silently denies an unknown id, so a typo would
        // hide a provider from everybody without an error.
        if (
            descriptor.Permissions.Any(permission =>
                permissions.Find(permission) is null
            )
        )
        {
            throw Invalid(
                "a provider names a permission that is not in the PermissionCatalog"
            );
        }
        if (
            descriptor.Types.IsDefaultOrEmpty
            || descriptor.Types.Length > SearchKeys.MaximumTypesPerProvider
            || descriptor.Types.Any(type => !SearchKeys.IsHitType(type))
        )
        {
            throw Invalid(
                "a provider declares no type, more than 16 or an invalid type"
            );
        }
        if (
            descriptor.Timeout is { } timeout
            && !SearchOptionsValidator.IsProviderTimeout(timeout)
        )
        {
            throw Invalid("a provider Timeout is outside 100 ms to 15 s");
        }
    }

    private static InvalidOperationException Invalid(string reason) =>
        new("Invalid search configuration: " + reason + ".");
}
