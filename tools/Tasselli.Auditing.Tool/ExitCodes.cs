namespace Tasselli.Auditing.Tool;

// The process exit codes of tasselli-audit.
internal static class ExitCodes
{
    // The bundle is consistent and proven by a trusted key.
    public const int Valid = 0;

    // The verifier reported at least one issue, including Unauthenticated.
    public const int Issues = 1;

    // Bad arguments, unreadable or malformed input; nothing was verified.
    public const int Usage = 2;
}
