using Tasselli.Kernel.Common;

namespace Tasselli.Application.Usage;

/// <summary>Error codes of usage memory.</summary>
public static class UsageErrors
{
    /// <summary>A malformed kind, id, limit, batch or body: 400.</summary>
    public const string InvalidInput = "Usage.InvalidInput";

    /// <summary>No Tasselli session identity or a null scope: 403.</summary>
    public const string Forbidden = "Usage.Forbidden";

    /// <summary>The scope source or the store threw or timed out: 503.</summary>
    public const string Unavailable = UsageUnavailableError.DefaultCode;

    /// <summary>A settings read or change in an impersonation session: 409.</summary>
    public const string ImpersonationRefused =
        ImpersonationRefusedError.DefaultCode;

    /// <summary>The product name of the refused settings action.</summary>
    public const string SettingsAction = "usage.settings";
}

/// <summary>
/// A usage error with a stable code. UseTasselliExceptionHandler and
/// ToApiResult answer Usage.InvalidInput with 400, Usage.Forbidden with 403,
/// Impersonation.ActorRefused with 409 and Usage.Unavailable with 503.
/// </summary>
public sealed class UsageException : Exception, IClientErrorException
{
    public string Code { get; }

    public Error? ClientError =>
        Code switch
        {
            UsageErrors.InvalidInput => Error.Failure(
                Code,
                "The usage request is not valid."
            ),
            UsageErrors.Forbidden => Error.Forbidden(
                Code,
                "Usage memory is not available for this caller."
            ),
            UsageErrors.Unavailable => new UsageUnavailableError(),
            UsageErrors.ImpersonationRefused => new ImpersonationRefusedError(
                UsageErrors.SettingsAction,
                null
            ),
            _ => null,
        };

    public UsageException(string code)
        : base("Usage error " + code + ".") => Code = code;
}
