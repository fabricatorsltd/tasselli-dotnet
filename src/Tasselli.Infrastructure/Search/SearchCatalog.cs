using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Search;

namespace Tasselli.Infrastructure.Search;

internal sealed record SearchProviderEntry(
    SearchProviderDescriptor Descriptor,
    Type ProviderType,
    int Index
);

// The closed catalog of providers, filled while the host registers them and
// read-only afterwards.
internal sealed class SearchCatalog
{
    public List<SearchProviderEntry> Providers { get; } = [];

    public static SearchCatalog For(IServiceCollection services)
    {
        if (
            services
                .FirstOrDefault(item =>
                    item.ServiceType == typeof(SearchCatalog)
                )
                ?.ImplementationInstance
            is SearchCatalog existing
        )
        {
            return existing;
        }
        SearchCatalog catalog = new();
        services.AddSingleton(catalog);
        return catalog;
    }
}
