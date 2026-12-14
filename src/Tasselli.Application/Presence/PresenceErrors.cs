using Tasselli.Kernel.Common;

namespace Tasselli.Application.Presence;

/// <summary>Error codes of document presence.</summary>
public static class PresenceErrors
{
    /// <summary>A malformed resource, no scope, or the authorizer answered Denied: 404.</summary>
    public const string NotFound = "Presence.NotFound";

    /// <summary>A malformed client id, state or body: 400.</summary>
    public const string InvalidInput = "Presence.InvalidInput";

    /// <summary>The session holds MaximumResourcesPerSession live entries: 409.</summary>
    public const string TooManyResources = "Presence.TooManyResources";

    /// <summary>The scope source, the authorizer or the store threw or timed out: 503.</summary>
    public const string Unavailable = PresenceUnavailableError.DefaultCode;

    /// <summary>The hub refused a watch; the client stops.</summary>
    public const string Denied = "Presence.Denied";
}

/// <summary>
/// A presence error with a stable code. UseTasselliExceptionHandler and
/// ToApiResult answer Presence.NotFound with 404, Presence.InvalidInput with
/// 400, Presence.TooManyResources with 409 and Presence.Unavailable with 503.
/// </summary>
public sealed class PresenceException : Exception, IClientErrorException
{
    public string Code { get; }

    public Error? ClientError =>
        Code switch
        {
            PresenceErrors.NotFound => Error.NotFound(
                Code,
                "The resource was not found."
            ),
            PresenceErrors.InvalidInput => Error.Failure(
                Code,
                "The presence request is not valid."
            ),
            PresenceErrors.TooManyResources => Error.Conflict(
                Code,
                "The session is present on too many resources."
            ),
            PresenceErrors.Unavailable => new PresenceUnavailableError(),
            _ => null,
        };

    public PresenceException(string code)
        : base("Presence error " + code + ".") => Code = code;
}
