using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>What is logged for an exception that UseTasselliExceptionHandler answers.</summary>
public enum TasselliExceptionLogging
{
    /// <summary>ASP.NET Core logs the full exception, message included. This is the default.</summary>
    Full = 0,

    /// <summary>
    /// Tasselli logs a message that carries only the exception and inner exception types, the trace id and their
    /// stack traces, never an exception message; ambient logging scopes such as the request path still apply. This
    /// also covers an exception thrown after the response started and a failure of the handler itself. See
    /// TasselliExceptionHandlerOptions.Logging for what stays outside.
    /// </summary>
    Redacted = 1,

    /// <summary>
    /// Neither the ASP.NET Core exception handler nor Tasselli logs the exception, including one thrown after the
    /// response started. See TasselliExceptionHandlerOptions.Logging for what stays outside.
    /// </summary>
    None = 2,
}

/// <summary>Logging policy of UseTasselliExceptionHandler.</summary>
public sealed class TasselliExceptionHandlerOptions
{
    /// <summary>
    /// Defaults to Full. Redacted and None suppress the diagnostics of the ASP.NET Core exception handler middleware:
    /// its exception log, its HandledException diagnostic event and the error.type tag on request metrics. They also
    /// keep two exceptions away from ASP.NET Core and the server, which would log them in full: one thrown after the
    /// response started aborts the request, and a failure of the Tasselli handler answers an empty 500. Both paths
    /// set the exception type as error.type on the request metric and the server span, and Error status on the span,
    /// never the message. Not contained: a host-registered IExceptionHandler, middleware placed before
    /// UseTasselliExceptionHandler, Response.OnStarting and OnCompleted callbacks, and OpenTelemetry
    /// RecordException.
    /// </summary>
    public TasselliExceptionLogging Logging { get; set; }
}

/// <summary>
/// Answers unhandled exceptions with a failure envelope that carries the request trace id and no exception detail.
/// </summary>
public static partial class TasselliExceptionHandler
{
    /// <summary>Error code of the 500 envelope written for an unhandled exception.</summary>
    public const string ErrorCode = "General.Unexpected";

    /// <summary>Error code of the envelope written for a malformed request rejected by ASP.NET Core.</summary>
    public const string BadRequestCode = "General.BadRequest";

    private const int MaxLoggedExceptions = 16;

    private static readonly TimeSpan AbortLimit = TimeSpan.FromSeconds(1);

    private static readonly JsonSerializerOptions JsonOptions =
        new JsonSerializerOptions(
            JsonSerializerDefaults.Web
        ).AddErrorPolymorphism();

    /// <summary>
    /// Registers ASP.NET Core exception handling with the Tasselli envelope. Place it first, before routing,
    /// authentication and endpoints. ASP.NET Core still logs the exception; the response never contains it.
    /// </summary>
    public static IApplicationBuilder UseTasselliExceptionHandler(
        this IApplicationBuilder app
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.UseExceptionHandler(
                new ExceptionHandlerOptions
                {
                    ExceptionHandler = WriteAsync,
                    AllowStatusCode404Response = true,
                }
            )
            .Use(AwaitAbort);
    }

    /// <summary>
    /// Registers ASP.NET Core exception handling with the Tasselli envelope and the given logging policy. Place it
    /// first, before routing, authentication and endpoints. The response is the same in every mode, except that the
    /// empty 500 of a handler failure also carries the no-store and no-cache headers in Redacted and None. Containment
    /// covers only this pipeline; see TasselliExceptionHandlerOptions.Logging.
    /// </summary>
    public static IApplicationBuilder UseTasselliExceptionHandler(
        this IApplicationBuilder app,
        TasselliExceptionHandlerOptions options
    )
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(options);
        var handler = new ExceptionHandlerOptions
        {
            ExceptionHandler = WriteAsync,
            AllowStatusCode404Response = true,
        };
        ILogger? logger = null;
        switch (options.Logging)
        {
            case TasselliExceptionLogging.Full:
                return app.UseExceptionHandler(handler).Use(AwaitAbort);
            case TasselliExceptionLogging.Redacted:
            {
                ILogger redacted = app
                    .ApplicationServices.GetRequiredService<ILoggerFactory>()
                    .CreateLogger(typeof(TasselliExceptionHandler).FullName!);
                logger = redacted;
                handler.SuppressDiagnosticsCallback = context =>
                {
                    LogRedacted(
                        redacted,
                        context.HttpContext,
                        context.Exception,
                        LogUnhandled
                    );
                    return true;
                };
                break;
            }
            case TasselliExceptionLogging.None:
                handler.SuppressDiagnosticsCallback = static _ => true;
                break;
            default:
                throw new ArgumentOutOfRangeException(
                    "options.Logging",
                    "Unknown exception logging mode."
                );
        }

        // An exception that escapes the middleware is logged in full by it (event 1, 3) and by the server (Kestrel
        // event 13), so neither the handler failure nor an exception after the response started may escape.
        handler.ExceptionHandler = context =>
            WriteContainedAsync(context, logger);
        return app.UseExceptionHandler(handler)
            .Use(next =>
                context => AbortStartedResponseAsync(context, next, logger)
            )
            .Use(AwaitAbort);
    }

    // The server can report the loss of a connection to the read of the body an instant before it cancels
    // RequestAborted. The abort gets a moment to arrive, or ASP.NET Core logs a client that left as an error.
    private static RequestDelegate AwaitAbort(RequestDelegate next) =>
        async context =>
        {
            try
            {
                await next(context);
            }
            catch (IOException exception)
                when (IsConnectionLoss(exception)
                    && !context.RequestAborted.IsCancellationRequested
                )
            {
                await Task.Delay(AbortLimit, context.RequestAborted)
                    .ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
                throw;
            }
        };

    // Kestrel throws the first over HTTP/1.1, and an IOException around the second over HTTP/2.
    private static bool IsConnectionLoss(IOException exception) =>
        exception is ConnectionResetException
        || exception.InnerException is ConnectionAbortedException;

    private static Task WriteAsync(HttpContext context)
    {
        Exception? exception = context
            .Features.Get<IExceptionHandlerFeature>()
            ?.Error;
        (int status, Error error) = exception switch
        {
            BadHttpRequestException { StatusCode: >= 400 and < 500 } bad => (
                bad.StatusCode,
                Error.Failure(
                    BadRequestCode,
                    "The request could not be processed."
                )
            ),
            IClientErrorException { ClientError: { } client } => (
                ErrorHttpStatus.Resolve(client),
                client
            ),
            _ => (
                StatusCodes.Status500InternalServerError,
                Error.Problem(ErrorCode, "An unexpected error occurred.")
            ),
        };
        context.Response.StatusCode = status;
        context.Response.Headers.CacheControl = "no-store";
        // Only an exception that opts in; a RetryAfterError alone sends no
        // header here. The value is the body's, so both agree.
        if (
            exception is IRetryAfterException { RetryAfterSeconds: not null }
            && error is RetryAfterError retry
            && status
                is StatusCodes.Status429TooManyRequests
                    or StatusCodes.Status503ServiceUnavailable
        )
        {
            context.Response.Headers.RetryAfter =
                retry.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        }
        var envelope = new ResultEnvelope<object>(false, null, error)
        {
            TraceId = TasselliTraceId.Get(context),
        };
        return context.Response.WriteAsJsonAsync(
            envelope,
            JsonOptions,
            context.RequestAborted
        );
    }

    private static async Task WriteContainedAsync(
        HttpContext context,
        ILogger? logger
    )
    {
        try
        {
            await WriteAsync(context);
        }
        catch (Exception exception)
        {
            if (logger is not null && !IsClientAbort(context, exception))
            {
                LogRedacted(logger, context, exception, LogHandlerFailed);
            }

            // The middleware then reports the original exception through SuppressDiagnosticsCallback.
            RecordError(
                context,
                context.Features.Get<IExceptionHandlerFeature>()?.Error
                    ?? exception
            );
            if (context.Response.HasStarted)
            {
                context.Abort();
            }
            else
            {
                context.Response.Clear();
                context.Response.StatusCode =
                    StatusCodes.Status500InternalServerError;
            }
        }
    }

    private static async Task AbortStartedResponseAsync(
        HttpContext context,
        RequestDelegate next,
        ILogger? logger
    )
    {
        try
        {
            await next(context);
        }
        catch (Exception exception)
            when (context.Response.HasStarted
                && !IsClientAbort(context, exception)
            )
        {
            if (logger is not null)
            {
                LogRedacted(logger, context, exception, LogAborted);
            }

            RecordError(context, exception);
            context.Abort();
        }
    }

    // The error signal of a contained exception: its type only, never its message.
    private static void RecordError(HttpContext context, Exception exception)
    {
        string type = exception.GetType().FullName!;
        context
            .Features.Get<IHttpMetricsTagsFeature>()
            ?.Tags.Add(new("error.type", type));
        Activity? activity = context
            .Features.Get<IHttpActivityFeature>()
            ?.Activity
            ?? Activity.Current;
        activity
            ?.SetStatus(ActivityStatusCode.Error)
            .SetTag("error.type", type);
    }

    // The same test the ASP.NET Core middleware applies before its quiet Debug log of an aborted request.
    private static bool IsClientAbort(
        HttpContext context,
        Exception exception
    ) =>
        exception is OperationCanceledException or IOException
        && context.RequestAborted.IsCancellationRequested;

    private static void LogRedacted(
        ILogger logger,
        HttpContext context,
        Exception exception,
        Action<ILogger, string, string, string> log
    )
    {
        if (!logger.IsEnabled(LogLevel.Error))
        {
            return;
        }

        // Bounded walk: an aggregate can be wide and a custom InnerException can form a cycle.
        var chain = new List<Exception> { exception };
        for (
            int i = 0;
            i < chain.Count && chain.Count < MaxLoggedExceptions;
            i++
        )
        {
            IEnumerable<Exception> inner =
                chain[i] is AggregateException aggregate
                    ? aggregate.InnerExceptions
                : chain[i].InnerException is { } single ? [single]
                : [];
            chain.AddRange(inner.Take(MaxLoggedExceptions - chain.Count));
        }

        var stackTraces = new StringBuilder();
        // Indexed in the order of ExceptionTypes, so each type is logged once.
        for (int i = 0; i < chain.Count; i++)
        {
            stackTraces
                .Append('[')
                .Append(i)
                .Append(']')
                .AppendLine()
                .AppendLine(chain[i].StackTrace);
        }

        // Never pass the exception itself: sinks render its message.
        log(
            logger,
            string.Join(
                ", ",
                chain.Select(current => current.GetType().FullName)
            ),
            TasselliTraceId.Get(context),
            stackTraces.ToString()
        );
    }

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unhandled exception {ExceptionTypes} in trace {TraceId}; messages redacted. {StackTraces}"
    )]
    private static partial void LogUnhandled(
        ILogger logger,
        string exceptionTypes,
        string traceId,
        string stackTraces
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Unhandled exception {ExceptionTypes} in trace {TraceId} after the response started; "
            + "request aborted; messages redacted. {StackTraces}"
    )]
    private static partial void LogAborted(
        ILogger logger,
        string exceptionTypes,
        string traceId,
        string stackTraces
    );

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "Exception handler failed with {ExceptionTypes} in trace {TraceId}; messages redacted. {StackTraces}"
    )]
    private static partial void LogHandlerFailed(
        ILogger logger,
        string exceptionTypes,
        string traceId,
        string stackTraces
    );
}
