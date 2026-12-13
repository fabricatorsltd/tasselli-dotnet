using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>
/// Serves InteractiveSessionDefaults.IdentityCors and passes every other
/// policy name to the provider it wraps. An exact browser origin gets
/// credentials, a native WebView origin gets none, any other origin gets no
/// CORS headers. Vary: Origin is always set.
/// </summary>
internal sealed class IdentityCorsPolicyProvider(
    ICorsPolicyProvider inner,
    IOptions<SessionHttpOptions> sessions,
    IOptions<TasselliAssuranceOptions> assurance,
    IOptions<TasselliActionConfirmationOptions>? actions = null,
    IOptions<TasselliAccessOptions>? access = null
) : ICorsPolicyProvider
{
    private static readonly string[] Methods =
    [
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
    ];

    public Task<CorsPolicy?> GetPolicyAsync(
        HttpContext context,
        string? policyName
    )
    {
        if (
            !string.Equals(
                policyName,
                InteractiveSessionDefaults.IdentityCors,
                StringComparison.Ordinal
            )
        )
        {
            return inner.GetPolicyAsync(context, policyName);
        }
        IdentityCors.VaryByOrigin(context.Response);
        var policy = new CorsPolicy();
        string? origin =
            context.Request.Headers.Origin.Count == 1
                ? context.Request.Headers.Origin[0]
                : null;
        SessionHttpOptions options = sessions.Value;
        bool browser =
            origin is not null
            && options.BrowserOrigins.Contains(origin, StringComparer.Ordinal);
        bool native =
            origin is not null
            && options.NativeClients.Any(client =>
                client.WebViewOrigins.Contains(origin, StringComparer.Ordinal)
            );
        if (browser || native)
        {
            policy.Origins.Add(origin!);
            foreach (string method in Methods)
            {
                policy.Methods.Add(method);
            }
            foreach (
                string header in Headers(
                    assurance.Value,
                    actions?.Value,
                    access?.Value.RememberedFactor is not null
                )
            )
            {
                policy.Headers.Add(header);
            }
            policy.ExposedHeaders.Add(HeaderNames.RetryAfter);
            policy.SupportsCredentials = browser;
        }
        return Task.FromResult<CorsPolicy?>(policy);
    }

    private static IEnumerable<string> Headers(
        TasselliAssuranceOptions options,
        TasselliActionConfirmationOptions? actions,
        bool remembered
    )
    {
        yield return HeaderNames.ContentType;
        yield return HeaderNames.Authorization;
        yield return SessionHttpTransport.CsrfHeader;
        yield return SessionHttpTransport.BindingHeader;
        yield return options.StepUpHeader;
        if (actions is not null)
        {
            yield return actions.TicketHeader;
            yield return actions.OperationKeyHeader;
        }
        if (remembered)
        {
            // A native client in a web view presents its remembered factor.
            yield return SessionHttpTransport.RememberedFactorHeader;
        }
    }
}

internal static class IdentityCors
{
    /// <summary>Wraps the ICorsPolicyProvider registered at this point, or the default one, once.</summary>
    public static void Add(IServiceCollection services)
    {
        if (services.Any(item => item.ServiceType == typeof(CorsCheck)))
        {
            return;
        }
        services.AddSingleton(new CorsCheck());
        // Registers the CORS services and the default provider when the host
        // has not, so the order of AddCors and AddTasselliIdentity does not
        // matter.
        services.AddCors();
        ServiceDescriptor wrapped = services.Last(IsProvider);
        var decorator = ServiceDescriptor.Describe(
            typeof(ICorsPolicyProvider),
            provider => new IdentityCorsPolicyProvider(
                Inner(provider, wrapped),
                provider.GetRequiredService<IOptions<SessionHttpOptions>>(),
                provider.GetRequiredService<
                    IOptions<TasselliAssuranceOptions>
                >(),
                provider.GetService<ActionConfirmationRegistration>() is null
                    ? null
                    : provider.GetRequiredService<
                        IOptions<TasselliActionConfirmationOptions>
                    >(),
                provider.GetService<IOptions<TasselliAccessOptions>>()
            ),
            wrapped.Lifetime
        );
        services.Add(decorator);
        services
            .AddOptions<CorsCheck>()
            .Validate(
                _ => services.LastOrDefault(IsProvider) == decorator,
                "Register your ICorsPolicyProvider before AddTasselliIdentity; Tasselli wraps it."
            )
            .ValidateOnStart();
    }

    public static void VaryByOrigin(HttpResponse response)
    {
        if (
            !response
                .Headers.Vary.SelectMany(value =>
                    (value ?? "").Split(
                        ',',
                        StringSplitOptions.TrimEntries
                            | StringSplitOptions.RemoveEmptyEntries
                    )
                )
                .Contains(HeaderNames.Origin, StringComparer.OrdinalIgnoreCase)
        )
        {
            response.Headers.Append(HeaderNames.Vary, HeaderNames.Origin);
        }
    }

    private static ICorsPolicyProvider Inner(
        IServiceProvider provider,
        ServiceDescriptor wrapped
    ) =>
        (ICorsPolicyProvider)(
            wrapped switch
            {
                { ImplementationInstance: { } instance } => instance,
                { ImplementationFactory: { } factory } => factory(provider),
                _ => ActivatorUtilities.CreateInstance(
                    provider,
                    wrapped.ImplementationType!
                ),
            }
        );

    private static bool IsProvider(ServiceDescriptor item) =>
        item.ServiceType == typeof(ICorsPolicyProvider) && !item.IsKeyedService;

    private sealed class CorsCheck;
}
