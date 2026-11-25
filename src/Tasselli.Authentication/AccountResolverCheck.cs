using System.Collections.Concurrent;
using System.Reflection;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;

namespace Tasselli.Authentication;

// ResolveLoginAsync and ResolveSubjectAsync report the same blocked accounts.
// With only one overridden, the other default answers Active and a blocked
// account signs in through the sign-in methods that use it.
internal static class AccountResolverCheck
{
    internal const string StartMessage =
        "The registered IAuthenticationAccountResolver overrides only one of IAuthenticationAccountResolver.ResolveLoginAsync and IAuthenticationAccountResolver.ResolveSubjectAsync. Override both, so a blocked account is blocked for every sign-in method, or neither.";

    private static readonly ConcurrentDictionary<Type, bool> Checked = new();

    // The same check at start, over the registration the provider resolves.
    // A factory registration hides its type: Require still checks it when a
    // service is built.
    internal static bool Registered(IServiceCollection services)
    {
        ServiceDescriptor? registration = services.LastOrDefault(descriptor =>
            descriptor.ServiceType == typeof(IAuthenticationAccountResolver)
            && !descriptor.IsKeyedService
        );
        Type? type = registration?.ImplementationType
            ?? registration?.ImplementationInstance?.GetType();
        return type is null || Checked.GetOrAdd(type, Consistent);
    }

    internal static IAuthenticationAccountResolver Require(
        IAuthenticationAccountResolver resolver
    ) =>
        Checked.GetOrAdd(resolver.GetType(), Consistent)
            ? resolver
            : throw new InvalidOperationException(
                $"{resolver.GetType().FullName} overrides only one of IAuthenticationAccountResolver.ResolveLoginAsync and IAuthenticationAccountResolver.ResolveSubjectAsync. Override both, so a blocked account is blocked for every sign-in method, or neither."
            );

    private static bool Consistent(Type type)
    {
        InterfaceMapping map = type.GetInterfaceMap(
            typeof(IAuthenticationAccountResolver)
        );
        bool login = false;
        bool subject = false;
        for (int i = 0; i < map.InterfaceMethods.Length; i++)
        {
            bool overridden =
                map.TargetMethods[i].DeclaringType
                != typeof(IAuthenticationAccountResolver);
            switch (map.InterfaceMethods[i].Name)
            {
                case nameof(IAuthenticationAccountResolver.ResolveLoginAsync):
                    login = overridden;
                    break;
                case nameof(IAuthenticationAccountResolver.ResolveSubjectAsync):
                    subject = overridden;
                    break;
            }
        }
        return login == subject;
    }
}
