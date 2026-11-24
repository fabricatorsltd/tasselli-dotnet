using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Fabricators.Detection.AspNetCore.Honeypots;

// Records a hit on a honeypot path and always calls next, so the host's own
// not-found handling answers exactly as without the middleware.
internal sealed class HoneypotMiddleware(
    RequestDelegate next,
    HoneypotPaths paths,
    HoneypotMonitor monitor,
    Func<IEnumerable<EndpointDataSource>> sources
)
{
    private int _verified;

    public Task InvokeAsync(HttpContext context)
    {
        // Endpoints mapped after the middleware are checked once, on the
        // first request.
        if (Interlocked.Exchange(ref _verified, 1) == 0)
        {
            paths.EnsureNoMappedEndpoint(sources());
        }
        string? entry = paths.Match(context.Request.Path);
        if (entry is not null)
        {
            monitor.Record(
                entry,
                monitor.Trusted ? context.GetClientIpPartition() : null
            );
        }
        return next(context);
    }
}
