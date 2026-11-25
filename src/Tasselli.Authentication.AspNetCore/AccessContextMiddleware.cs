using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;

namespace Tasselli.Authentication.AspNetCore;

public static class AccessContextMiddleware
{
    /// <summary>
    /// Fills the access context of each request with the server-observed
    /// fields AccessContextOptions enables: the trusted client IP
    /// (ClientIpExtensions.GetClientIp, so place it after UseBffClientIp and
    /// the forwarded-headers middleware) and the User-Agent header. Never
    /// reads the request body: client labels and location come from the
    /// login service that validated them. Independent of SessionHttpOptions
    /// capture. Requires AddTasselliAccessContext.
    /// </summary>
    public static IApplicationBuilder UseTasselliAccessContext(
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
                "Call AddTasselliAccessContext before UseTasselliAccessContext."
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
