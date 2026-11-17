namespace Fabricators.Application.Mailing;

public enum MailTransportCause
{
    Tls,
    Socket,
    Protocol,
    Authentication,
    Configuration,
    Timeout,
    Io,
}

/// <summary>
/// Safe operational context. Contains no server replies, addresses, credentials,
/// certificate contents or raw exception messages. Not a retry instruction.
/// </summary>
public sealed record MailFailureDiagnostics(
    MailTransportCause Cause,
    int? SocketErrorCode = null
);
