using System.Collections.Immutable;
using System.Reflection;
using System.Runtime.CompilerServices;

namespace Fabricators.Kernel.AspNetCore;

internal static class EndpointCatalog
{
    private static readonly ConditionalWeakTable<
        Assembly,
        Lazy<ImmutableArray<Type>>
    > Catalogs = [];

    public static ImmutableArray<Type> For(Assembly assembly) =>
        Catalogs
            .GetValue(assembly, static approved =>
                new(() =>
                    [
                        .. approved
                            .GetTypes()
                            .Where(type =>
                                type is { IsClass: true, IsAbstract: false }
                                && !type.ContainsGenericParameters
                                && type.IsAssignableTo(typeof(IEndpoint))
                            ),
                    ]
                )
            )
            .Value;
}
