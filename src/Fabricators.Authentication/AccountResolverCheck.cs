using System.Collections.Concurrent;
using System.Reflection;
using Fabricators.Application.Security.Passwords;

namespace Fabricators.Authentication;

// ResolveLoginAsync and ResolveSubjectAsync report the same blocked accounts.
// With only one overridden, the other default answers Active and a blocked
// account signs in through the sign-in methods that use it.
internal static class AccountResolverCheck
{
    private static readonly ConcurrentDictionary<Type, bool> Checked = new();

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
