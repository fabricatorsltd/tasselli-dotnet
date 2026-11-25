namespace Tasselli.Detection.Drill.Tool;

// The process exit codes of tasselli-drill.
internal static class ExitCodes
{
    // The run finished and every step passed or was skipped.
    public const int Passed = 0;

    // The run finished and at least one step failed.
    public const int Failed = 1;

    // Bad arguments, URL, key or key file; nothing was sent.
    public const int Usage = 2;

    // No usable answer: connection error, TLS error, timeout, interruption.
    public const int Network = 3;

    // The host answered 401: key mismatch, clock skew over 5 minutes, or a
    // replayed token.
    public const int Unauthorized = 4;

    // The host answered 404: the drill gate is closed or the URL is wrong.
    public const int GateClosed = 5;

    // Any other answer: 400, 413, 3xx, 5xx, or a body that is not a report.
    public const int Unexpected = 6;
}
