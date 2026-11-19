using System.Text;
using System.Text.Json;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>What is logged for an exception that UseFoundationExceptionHandler answers.</summary>
public enum FoundationExceptionLogging
{
    /// <summary>ASP.NET Core logs the full exception, message included. This is the default.</summary>
    Full = 0,

    /// <summary>
    /// Foundation logs a message that carries only the exception and inner exception types, the trace id and their
    /// stack traces, never an exception message; ambient logging scopes such as the request path still apply.
    /// </summary>
    Redacted = 1,

    /// <summary>Neither the ASP.NET Core exception handler nor Foundation logs the exception.</summary>
    None = 2,
}

/// <summary>Logging policy of UseFoundationExceptionHandler.</summary>
public sealed class FoundationExceptionHandlerOptions
{
    /// <summary>
    /// Defaults to Full. Redacted and None suppress the diagnostics of the ASP.NET Core exception handler middleware:
    /// its exception log, its HandledException diagnostic event and the error.type tag on request metrics. An exception
    /// thrown after the response started, or by the handler itself, is still logged in full by ASP.NET Core.
    /// </summary>
    public FoundationExceptionLogging Logging { get; set; }
}

/// <summary>
/// Answers unhandled exceptions with a failure envelope that carries the request trace id and no exception detail.
/// </summary>
public static partial class FoundationExceptionHandler
{
    /// <summary>Error code of the 500 envelope written for an unhandled exception.</summary>
    public const string ErrorCode = "General.Unexpected";

    /// <summary>Error code of the envelope written for a malformed request rejected by ASP.NET Core.</summary>
    public const string BadRequestCode = "General.BadRequest";

    private const int MaxLoggedExceptions = 16;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    /// <summary>
    /// Registers ASP.NET Core exception handling with the Foundation envelope. Place it first, before routing,
    /// authentication and endpoints. ASP.NET Core still logs the exception; the response never contains it.
    /// </summary>
    public static IApplicationBuilder UseFoundationExceptionHandler(this IApplicationBuilder app)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseExceptionHandler(
            new ExceptionHandlerOptions { ExceptionHandler = WriteAsync, AllowStatusCode404Response = true });
    }

    /// <summary>
    /// Registers ASP.NET Core exception handling with the Foundation envelope and the given logging policy. Place it
    /// first, before routing, authentication and endpoints. The response is the same in every mode.
    /// </summary>
    public static IApplicationBuilder UseFoundationExceptionHandler(
        this IApplicationBuilder app, FoundationExceptionHandlerOptions options)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        var handler = new ExceptionHandlerOptions { ExceptionHandler = WriteAsync, AllowStatusCode404Response = true };
        switch (options.Logging)
        {
            case FoundationExceptionLogging.Full:
                break;
            case FoundationExceptionLogging.Redacted:
            {
                ILogger logger = app.ApplicationServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(FoundationExceptionHandler).FullName!);
                handler.SuppressDiagnosticsCallback = context =>
                {
                    LogRedacted(logger, context.HttpContext, context.Exception);
                    return true;
                };
                break;
            }
            case FoundationExceptionLogging.None:
                handler.SuppressDiagnosticsCallback = static _ => true;
                break;
            default:
                throw new ArgumentOutOfRangeException("options.Logging", "Unknown exception logging mode.");
        }

        return app.UseExceptionHandler(handler);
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

    private static void LogRedacted(ILogger logger, HttpContext context, Exception exception)
    {
        if (!logger.IsEnabled(LogLevel.Error))
        {
            return;
        }

        // Bounded walk: an aggregate can be wide and a custom InnerException can form a cycle.
        var chain = new List<Exception> { exception };
        for (int i = 0; i < chain.Count && chain.Count < MaxLoggedExceptions; i++)
        {
            IEnumerable<Exception> inner = chain[i] is AggregateException aggregate
                ? aggregate.InnerExceptions
                : chain[i].InnerException is { } single ? [single] : [];
            chain.AddRange(inner.Take(MaxLoggedExceptions - chain.Count));
        }

        var stackTraces = new StringBuilder();
        // Indexed in the order of ExceptionTypes, so each type is logged once.
        for (int i = 0; i < chain.Count; i++)
        {
            stackTraces.Append('[').Append(i).Append(']').AppendLine().AppendLine(chain[i].StackTrace);
        }

        // Never pass the exception itself: sinks render its message.
        LogUnhandled(logger, string.Join(", ", chain.Select(current => current.GetType().FullName)),
            FoundationTraceId.Get(context), stackTraces.ToString());
    }

    [LoggerMessage(Level = LogLevel.Error,
        Message = "Unhandled exception {ExceptionTypes} in trace {TraceId}; messages redacted. {StackTraces}")]
    private static partial void LogUnhandled(ILogger logger, string exceptionTypes, string traceId, string stackTraces);
}
