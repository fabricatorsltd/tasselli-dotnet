namespace Fabricators.Application.Mailing;

/// <summary>Confirms configured connection checks, not message acceptance or delivery.</summary>
public sealed record MailConnectionVerification(
    string ConnectionId,
    long ConnectionRevision,
    MailProvider Provider,
    DateTimeOffset VerifiedAt
)
{
    public override string ToString() => "[mail connection verification]";
}

/// <summary>Checks an authorized connection selector without submitting a message.</summary>
public interface IConnectedMailConnectionVerifier
{
    Task<MailConnectionVerification> VerifyAsync(
        string connectionId,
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

/// <summary>Stable failure classification without raw provider replies or inner errors.</summary>
public sealed class MailConnectionVerificationException(MailFailure failure)
    : Exception("Mail connection verification failed: " + failure)
{
    public MailFailure Failure { get; } = failure;
}
