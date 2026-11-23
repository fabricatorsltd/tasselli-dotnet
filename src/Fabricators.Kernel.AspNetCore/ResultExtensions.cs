using System.Globalization;
using Fabricators.Kernel.Common;
using Microsoft.AspNetCore.Http;

namespace Fabricators.Kernel.AspNetCore;

public static class ResultExtensions
{
    /// <summary>
    /// Maps an <see cref="Error"/> to the HTTP status code the client should see.
    /// The status comes from <see cref="ErrorHttpStatus"/> (a generic default
    /// table plus the product override), so handler authors return a
    /// <c>Result.Failure(Error.NotFound(...))</c> and never reach for inline
    /// status wrappers. A <see cref="RetryAfterError"/> answered with 429 or 503
    /// also sets the <c>Retry-After</c> header (seconds). The written body carries
    /// the request <see cref="FoundationTraceId"/> as <c>traceId</c>.
    /// </summary>
    private static FailureResult<T> FailureToHttp<T>(
        Error error,
        T? value = default
    ) =>
        new FailureResult<T>(
            new ResultEnvelope<T>(false, value, error),
            ErrorHttpStatus.Resolve(error)
        );

    private sealed class FailureResult<T>(
        ResultEnvelope<T> envelope,
        int status
    ) : IResult, IStatusCodeHttpResult, IValueHttpResult, IContentTypeHttpResult
    {
        public int? StatusCode => status;

        public object? Value => envelope;

        public string? ContentType => null;

        public Task ExecuteAsync(HttpContext httpContext)
        {
            ArgumentNullException.ThrowIfNull(httpContext);
            if (
                envelope.Error is RetryAfterError retry
                && status
                    is StatusCodes.Status429TooManyRequests
                        or StatusCodes.Status503ServiceUnavailable
            )
            {
                httpContext.Response.Headers.RetryAfter =
                    retry.RetryAfterSeconds.ToString(
                        CultureInfo.InvariantCulture
                    );
            }

            ResultEnvelope<T> body = envelope with
            {
                TraceId = FoundationTraceId.Get(httpContext),
            };
            return Results
                .Json(body, statusCode: status)
                .ExecuteAsync(httpContext);
        }
    }

    public static IResult ToApiResult(this Result result) =>
        result.IsSuccess
            ? Results.Ok(new ResultEnvelope<object>(true, null, null))
            : FailureToHttp<object>(result.Error);

    public static IResult ToApiResult<T>(this Result<T> result) =>
        result.IsSuccess
            ? Results.Ok(new ResultEnvelope<T>(true, result.Value, null))
            : FailureToHttp<T>(result.Error);

    /// <summary>
    /// Projects the success value before wrapping, useful when the domain result type (e.g. AuthResult)
    /// must not be sent to the client directly.
    /// </summary>
    public static IResult ToApiResult<TValue, TOut>(
        this Result<TValue> result,
        Func<TValue, TOut> selector
    ) =>
        result.IsSuccess
            ? Results.Ok(
                new ResultEnvelope<TOut>(true, selector(result.Value), null)
            )
            : FailureToHttp<TOut>(result.Error);

    public static TOut Match<TOut>(
        this Result result,
        Func<TOut> onSuccess,
        Func<Error, TOut> onFailure
    ) => result.IsSuccess ? onSuccess() : onFailure(result.Error);

    public static TOut Match<TOut>(
        this Result result,
        Func<TOut> onSuccess,
        Func<Error, TOut> onFailure,
        Func<Error, TOut> onValidationFailure
    ) =>
        result.IsSuccess ? onSuccess()
        : result.Error is ValidationError ? onValidationFailure(result.Error)
        : onFailure(result.Error);

    public static TOut Match<TValue, TOut>(
        this Result<TValue> result,
        Func<TValue, TOut> onSuccess,
        Func<Error, TOut> onFailure
    ) => result.IsSuccess ? onSuccess(result.Value) : onFailure(result.Error);

    public static TOut Match<TValue, TOut>(
        this Result<TValue> result,
        Func<TValue, TOut> onSuccess,
        Func<Error, TOut> onFailure,
        Func<Error, TOut> onValidationFailure
    ) =>
        result.IsSuccess ? onSuccess(result.Value)
        : result.Error is ValidationError ? onValidationFailure(result.Error)
        : onFailure(result.Error);
}
