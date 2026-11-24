using Fabricators.Detection.Drill;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;

namespace Fabricators.Detection.AspNetCore.Drill;

// What a verified drill token left on the request: the run it belongs to.
internal sealed record DrillRequestFeature(Guid RunId)
{
    public override string ToString() => "[drill request]";
}

// Adds the drill middleware first in the pipeline, inside the gate only: when
// the gate is closed at start, no drill code is in the pipeline at all.
internal sealed class DrillStartupFilter(DrillGateState gate) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(
        Action<IApplicationBuilder> next
    ) =>
        app =>
        {
            if (gate.IsOpen)
            {
                app.UseMiddleware<DrillMiddleware>();
            }
            next(app);
        };

    public override string ToString() => "[drill startup filter]";
}

// Verifies a drill token once per request (design 9). A request without a
// Drill authorization, a malformed or unverifiable token, a closed gate or a
// body too large to hash passes through untouched and unauthenticated. A
// token whose MAC verifies but whose (runId, nonce) was used before is
// refused with 401 and goes no further. Otherwise the run is put on the
// request (DrillRequestFeature, read by the drill route), the source address
// becomes the run's TEST-NET-2 address and the run scope covers the rest of
// the pipeline, so every signal raised inside it is a drill signal of the
// run. The token is bound to the method, path and query, body, run, nonce and
// timestamp, so it authorizes this one request and nothing else.
internal sealed class DrillMiddleware(
    RequestDelegate next,
    DrillGateState gate,
    DrillReplayMemory replay,
    DrillNetwork network,
    TimeProvider clock
)
{
    internal const int MaximumBodyBytes = 64 * 1024;

    public async Task InvokeAsync(HttpContext context)
    {
        string? header = context.Request.Headers.Authorization;
        if (
            header is null
            || !header.StartsWith(
                DrillTokenFormat.Scheme + " ",
                StringComparison.Ordinal
            )
            || !gate.IsOpen
        )
        {
            await next(context);
            return;
        }
        byte[]? body = await ReadBodyAsync(context.Request);
        if (body is null)
        {
            context.Response.StatusCode = StatusCodes.Status413PayloadTooLarge;
            return;
        }
        byte[] key = gate.Options.Key.ToArray();
        bool valid;
        Guid run;
        string nonce;
        try
        {
            valid = DrillTokenFormat.TryVerify(
                key,
                header,
                context.Request.Method,
                context.Request.GetEncodedPathAndQuery(),
                body,
                clock.GetUtcNow(),
                out run,
                out nonce
            );
        }
        finally
        {
            Array.Clear(key);
        }
        if (!valid)
        {
            await next(context);
            return;
        }
        if (!replay.TryUse(run, nonce))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            return;
        }
        context.Features.Set(new DrillRequestFeature(run));
        context.Connection.RemoteIpAddress = network.AddressFor(run);
        using IDisposable scope = DrillRunScope.Begin(run);
        await next(context);
    }

    public override string ToString() => "[drill middleware]";

    // The whole body, rewound for the pipeline; null above the limit.
    private static async Task<byte[]?> ReadBodyAsync(HttpRequest request)
    {
        if (request.ContentLength is > MaximumBodyBytes)
        {
            return null;
        }
        request.EnableBuffering(MaximumBodyBytes, MaximumBodyBytes);
        using var buffer = new MemoryStream();
        try
        {
            await request.Body.CopyToAsync(buffer);
        }
        catch (Exception error)
            when (error is InvalidDataException or IOException)
        {
            return null;
        }
        request.Body.Position = 0;
        return buffer.ToArray();
    }
}
