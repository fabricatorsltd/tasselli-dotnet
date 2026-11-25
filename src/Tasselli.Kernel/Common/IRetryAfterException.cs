namespace Tasselli.Kernel.Common;

/// <summary>
/// An IClientErrorException that asks UseTasselliExceptionHandler to send Retry-After when its ClientError is a
/// RetryAfterError answered with 429 or 503. The header carries the error's seconds; null sends no header.
/// </summary>
public interface IRetryAfterException : IClientErrorException
{
    /// <summary>Null sends no Retry-After header.</summary>
    int? RetryAfterSeconds { get; }
}
