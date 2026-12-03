using Tasselli.Application.Security.ActionLimits;
using Tasselli.Kernel.Common;

namespace Tasselli.Application.Notifications;

/// <summary>
/// A notification error with a stable code. UseTasselliExceptionHandler
/// answers Notifications.NotFound with 404, Notifications.Mandatory with 409,
/// Notifications.InvalidSetting with 400 and ActionLimit.Exceeded with 429
/// and Retry-After; Notifications.WrongStore is a programming error and
/// stays a 500.
/// </summary>
public sealed class NotificationException : Exception, IRetryAfterException
{
    public string Code { get; }

    /// <summary>Set with ActionLimit.Exceeded.</summary>
    public int? RetryAfterSeconds { get; }

    public NotificationException(string code)
        : base("Notification error " + code + ".") => Code = code;

    public NotificationException(string code, int retryAfterSeconds)
        : this(code) => RetryAfterSeconds = retryAfterSeconds;

    public Error? ClientError =>
        Code switch
        {
            NotificationErrors.NotFound => Error.NotFound(
                Code,
                "The notification resource was not found."
            ),
            NotificationErrors.Mandatory => Error.Conflict(
                Code,
                "The notification type is mandatory."
            ),
            NotificationErrors.InvalidSetting => Error.Failure(
                Code,
                "The setting is not valid."
            ),
            ActionLimits.ErrorCode => new RetryAfterError(
                Code,
                "Too many notifications.",
                RetryAfterSeconds ?? 1
            ),
            _ => null,
        };
}
