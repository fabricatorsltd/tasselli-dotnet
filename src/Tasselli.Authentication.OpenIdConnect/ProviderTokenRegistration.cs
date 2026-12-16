using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Tasselli.Application.Security.OpenIdConnect;

namespace Tasselli.Authentication.OpenIdConnect;

internal static class ProviderTokenRegistration
{
    // Both registrations call this: scoped, so one per request. A host that
    // keeps no provider tokens never resolves it.
    internal static void AddSubject(IServiceCollection services) =>
        services.TryAddScoped<ProviderTokenSubject>();

    // Only when some provider or driver keeps tokens, so a host without
    // retention sees no new start check.
    internal static void RequireSink(IServiceCollection services) =>
        services
            .AddOptions<ProviderTokenSinkCheck>()
            .Validate<IServiceProviderIsService>(
                (_, registered) =>
                    registered.IsService(typeof(IProviderTokenSink)),
                "A provider with TokenRetention needs an IProviderTokenSink."
            )
            .ValidateOnStart();
}

internal sealed class ProviderTokenSinkCheck;
