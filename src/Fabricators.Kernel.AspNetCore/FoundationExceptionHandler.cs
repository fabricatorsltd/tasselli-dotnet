using System.Text.Json;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// Answers unhandled exceptions with a failure envelope that carries the request trace id and no exception detail.
/// </summary>
public static class FoundationExceptionHandler
{
    /// <summary>Error code of the 500 envelope written for an unhandled exception.</summary>
    public const string ErrorCode = "General.Unexpected";

    /// <summary>Error code of the envelope written for a malformed request rejected by ASP.NET Core.</summary>
    public const string BadRequestCode = "General.BadRequest";

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// Registers ASP.NET Core exception handling with the Foundation envelope. Place it first, before routing,
    /// authentication and endpoints. ASP.NET Core still logs the exception; the response never contains it.
    /// </summary>
    public static IApplicationBuilder UseFoundationExceptionHandler(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseExceptionHandler(new ExceptionHandlerOptions { ExceptionHandler = WriteAsync });
    }

    private static Task WriteAsync(HttpContext context)
    {
        Exception? exception = context.Features.Get<IExceptionHandlerFeature>()?.Error;
        (int status, Error error) = exception switch
        {
            BadHttpRequestException { StatusCode: >= 400 and < 500 } bad =>
                (bad.StatusCode, Error.Failure(BadRequestCode, "The request could not be processed.")),
            IClientErrorException { ClientError: { } client } => (ErrorHttpStatus.Resolve(client), client),
            _ => (StatusCodes.Status500InternalServerError, Error.Problem(ErrorCode, "An unexpected error occurred.")),
        };
        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        var envelope = new ResultEnvelope<object>(false, null, error) { TraceId = FoundationTraceId.Get(context) };
        return context.Response.WriteAsJsonAsync(envelope, JsonOptions, context.RequestAborted);
    }
}
