namespace Tasselli.Recovery;

/// <summary>
/// Reads what the backup tool of the host reported, from wherever it writes it.
/// Tasselli needs no access to the backups. Register it, as a singleton when it
/// can be one.
/// </summary>
public interface IBackupStatusSource
{
    /// <summary>The status of one backup, or null when there is none. Called for every configured name at the same time, so it must accept concurrent calls. The token ends after 5 seconds, and a call that is still running then is not repeated until it ends.</summary>
    ValueTask<BackupStatus?> ReadAsync(
        string name,
        CancellationToken cancellationToken
    );
}

/// <summary>What is known about one backup.</summary>
/// <param name="LastSuccess">When a backup last succeeded, or null when none did.</param>
/// <param name="LastFailure">When a backup last failed, or null when none did.</param>
/// <param name="LastRestoreTest">When a restore of the backup was last tried with success, or null when none was.</param>
public sealed record BackupStatus(
    DateTimeOffset? LastSuccess,
    DateTimeOffset? LastFailure,
    DateTimeOffset? LastRestoreTest
);
