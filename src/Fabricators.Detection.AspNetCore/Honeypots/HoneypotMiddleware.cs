using Fabricators.Kernel.AspNetCore;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Detection.AspNetCore.Honeypots;

// Records a hit on a honeypot path and always calls next, so the host's own
// not-found handling answers exactly as without the middleware. A conflict
// found at startup fails every request and records nothing.
internal sealed class HoneypotMiddleware(
    RequestDelegate next,
    HoneypotPaths paths,
    HoneypotMonitor monitor,
    HoneypotGuard guard
)
{
    public Task InvokeAsync(HttpContext context)
    {
        if (guard.Failure is { } failure)
        {
            throw new InvalidOperationException(failure.Message, failure);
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
