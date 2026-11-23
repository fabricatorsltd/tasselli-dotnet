using Fabricators.Application.Security.StrongAuthentication;
using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.AspNetCore;

public static class AccessContextMiddleware
{
    /// <summary>
    /// Fills the access context of each request with the server-observed
    /// fields AccessContextOptions enables: the trusted client IP
    /// (ClientIpExtensions.GetClientIp, so place it after UseBffClientIp and
    /// the forwarded-headers middleware) and the User-Agent header. Never
    /// reads the request body: client labels and location come from the
    /// login service that validated them. Independent of SessionHttpOptions
    /// capture. Requires AddFoundationAccessContext.
    /// </summary>
    public static IApplicationBuilder UseFoundationAccessContext(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        IServiceProvider services = app.ApplicationServices;
        if (
            services.GetService<IServiceProviderIsService>() is not { } known
            || !known.IsService(typeof(IAccessContextAccessor))
        )
        {
            throw new InvalidOperationException(
                "Call AddFoundationAccessContext before UseFoundationAccessContext."
            );
        }
        AccessContextOptions options = services
            .GetRequiredService<IOptions<AccessContextOptions>>()
            .Value;
        TimeProvider clock = services.GetRequiredService<TimeProvider>();
        return app.Use(
            async (context, next) =>
            {
                using IDisposable scope = AccessContextAccessor.Begin(
                    options,
                    clock,
                    options.CaptureIpAddress ? context.GetClientIp() : null,
                    options.CaptureUserAgent
                        ? context.Request.Headers.UserAgent.ToString()
                        : null
                );
                await next(context);
            }
        );
    }
}
