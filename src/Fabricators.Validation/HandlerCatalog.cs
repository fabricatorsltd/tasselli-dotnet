using System.Collections.Immutable;
using System.Reflection;
using System.Runtime.CompilerServices;

namespace Fabricators.Validation;

internal static class HandlerCatalog
{
    private static readonly ConditionalWeakTable<
        Assembly,
        Lazy<ImmutableArray<(Type Service, Type Implementation)>>
    > Catalogs = [];

    public static ImmutableArray<(Type Service, Type Implementation)> For(
        Assembly assembly
    ) =>
        Catalogs
            .GetValue(assembly, static approved =>
                new(() =>
                    [
                        .. approved
                            .GetTypes()
                            .Where(type =>
                                type is { IsClass: true, IsAbstract: false }
                                && !type.ContainsGenericParameters
                            )
                            .SelectMany(type =>
                                HandlerRegistration
                                    .HandlerInterfaces(type)
                                    .Select(service => (service, type))
                            ),
                    ]
                )
            )
            .Value;
}
