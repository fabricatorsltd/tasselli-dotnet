namespace Tasselli.Auditing;

// A type of its own, so that a log can show its text: it names the chain and
// what to do, and holds no value of an entry.
internal sealed class AuditHeadMissingException(string chainId)
    : InvalidOperationException(
        $"The audit chain {chainId} has seals or checkpoints but no head. The sealer does not create it again: restore the head row from the backup its newest seal comes from."
    );
