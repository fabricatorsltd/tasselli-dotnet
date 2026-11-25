namespace Tasselli.Auditing.Tool;

// The parsed command line. A refusal names the option and says what is wrong.
internal sealed record AuditArguments(
    string Bundle,
    string? KeysFile,
    string? CheckpointsFile,
    bool Json
)
{
    public const string Usage = """
        Usage: tasselli-audit verify <bundle> [--keys <keys.json>]
                                     [--checkpoints <anchors.jsonl>] [--json]

        Verifies an exported audit bundle (JSON Lines) without the application:
        sequence density, content hashes, the hash chain and every checkpoint.
        Exit codes:
          0 consistent and proven by a trusted key
          1 issues found, including Unauthenticated
          2 usage error or unreadable or malformed input

        Options:
          --keys <file>         Trusted public keys: a JSON array of
                                {"keyId", "algorithm", "publicKey"} with an
                                optional "validFrom" and "validUntil". Without
                                it the keys inside the bundle are used, which
                                proves the bundle is consistent but not who
                                produced it, and the result is Unauthenticated.
          --checkpoints <file>  Checkpoints kept outside the database (earlier
                                exports, receipts), one JSON object per line
                                in the bundle's checkpoint format. Lines that
                                are not checkpoints are ignored, so an earlier
                                bundle works. One beyond the bundle's last
                                entry is Truncated, even beyond the manifest's
                                range (the manifest is not signed), so for a
                                partial export give only checkpoints up to
                                its end.
          --json                Print the result as JSON.
          -h, --help            Show this text.

        Unauthenticated is not tampering. It means no checkpoint signed by a
        trusted key covers the last entry, so the origin is unproven.
        A broken chain, an altered entry or a removed tail is reported
        under its own issue kind. Entries that end before the manifest's
        toSequence are Truncated, and a bundle without entries is never
        valid.
        """;

    public static bool TryParse(
        IReadOnlyList<string> args,
        out AuditArguments? parsed,
        out string? error,
        out bool help
    )
    {
        parsed = null;
        error = null;
        help = false;
        if (args.Count == 0)
        {
            error = "A command is required: verify.";
            return false;
        }
        if (args.Any(arg => arg is "-h" or "--help" or "-?"))
        {
            help = true;
            return true;
        }
        if (args[0] != "verify")
        {
            error = "Unknown command. Use: verify.";
            return false;
        }
        string? bundle = null;
        string? keys = null;
        string? checkpoints = null;
        bool json = false;
        for (int index = 1; index < args.Count; index++)
        {
            string arg = args[index];
            switch (arg)
            {
                case "--json":
                    if (json)
                    {
                        error = "--json is given twice.";
                        return false;
                    }
                    json = true;
                    break;
                case "--keys":
                case "--checkpoints":
                    if (
                        index + 1 >= args.Count
                        || args[index + 1]
                            .StartsWith("--", StringComparison.Ordinal)
                    )
                    {
                        error = arg + " needs a file path.";
                        return false;
                    }
                    string value = args[++index];
                    if ((arg == "--keys" ? keys : checkpoints) is not null)
                    {
                        error = arg + " is given twice.";
                        return false;
                    }
                    if (arg == "--keys")
                    {
                        keys = value;
                    }
                    else
                    {
                        checkpoints = value;
                    }
                    break;
                default:
                    if (arg.StartsWith("--", StringComparison.Ordinal))
                    {
                        error = "Unknown option " + arg + ".";
                        return false;
                    }
                    if (bundle is not null)
                    {
                        error = "Only one bundle can be verified at a time.";
                        return false;
                    }
                    bundle = arg;
                    break;
            }
        }
        if (bundle is null)
        {
            error = "The bundle path is required.";
            return false;
        }
        parsed = new AuditArguments(bundle, keys, checkpoints, json);
        return true;
    }
}
