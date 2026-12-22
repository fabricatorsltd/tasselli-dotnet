namespace Tasselli.Application.Mailing;

/// <summary>What a successful check confirmed.</summary>
public enum MailVerificationScope
{
    /// <summary>The verifier does not say.</summary>
    Unspecified,

    /// <summary>The provider accepted the credentials; whether they may send from the mailbox is unknown.</summary>
    Credentials,
}

/// <summary>Confirms configured connection checks, not message acceptance or delivery.</summary>
public sealed record MailConnectionVerification(
    string ConnectionId,
    long ConnectionRevision,
    MailProvider Provider,
    DateTimeOffset VerifiedAt
)
{
    public MailVerificationScope Scope { get; init; }

    public override string ToString() => "[mail connection verification]";
}

/// <summary>Checks an authorized connection selector without submitting a message.</summary>
public interface IConnectedMailConnectionVerifier
{
    /// <summary>databaseIndex names the database of the connection; null on a host without tenant databases.</summary>
    Task<MailConnectionVerification> VerifyAsync(
        string connectionId,
        short? databaseIndex,
        CancellationToken cancellationToken = default
    );
}

/// <summary>Provider adapter that rechecks the trusted snapshot before network I/O.</summary>
public interface IMailConnectionVerifier
{
    MailProvider Provider { get; }

    Task<MailConnectionVerification> VerifyAsync(
        MailConnection connection,
        CancellationToken cancellationToken = default
    );
}

/// <summary>Stable classification and safe diagnostics, without raw replies.</summary>
public sealed class MailConnectionVerificationException(MailFailure failure)
    : Exception("Mail connection verification failed: " + failure)
{
    public MailFailure Failure { get; } = failure;
    public MailFailureDiagnostics? Diagnostics { get; init; }
    public int? StatusCode { get; init; }
}
