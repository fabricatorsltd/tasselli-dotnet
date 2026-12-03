using System.Globalization;

namespace Tasselli.Auditing.Tool;

// The parsed command line. A refusal names the option and says what is wrong.
internal sealed record AuditArguments(
    string Bundle,
    string? KeysFile,
    string? CheckpointsFile,
    bool Json
)
{
    // The retention class "" (partitions without one) is named "default".
    public const string DefaultClass = "default";

    /// <summary>Trusted retention public keys, in the --keys format.</summary>
    public string? RetentionKeysFile { get; init; }

    /// <summary>Minimum retention per retention class ("" for partitions without one).</summary>
    public IReadOnlyDictionary<
        string,
        TimeSpan
    > MinimumRetention { get; init; } = new Dictionary<string, TimeSpan>();

    public const string Usage = """
        Usage: tasselli-audit verify <bundle> [--keys <keys.json>]
                                     [--checkpoints <anchors.jsonl>]
                                     [--retention-keys <keys.json>]
                                     [--minimum-retention <class>=<days>d]...
                                     [--json]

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
          --retention-keys <file>
                                Trusted retention public keys, in the --keys
                                format. They verify the retirement a bundle of
                                a retired chain starts after (its manifest's
                                "origin"), never a checkpoint.
          --minimum-retention <class>=<days>d
                                The minimum retention of a retention class,
                                repeatable; "default" names partitions without
                                a class, for example default=3653d r2=731d. A
                                bundle with an origin is refused without
                                --retention-keys and a value for its class.
          --json                Print the result as JSON.
          -h, --help            Show this text.

        Unauthenticated is not tampering. It means no checkpoint signed by a
        trusted key covers the last entry, so the origin is unproven.
        A broken chain, an altered entry or a removed tail is reported
        under its own issue kind. Entries that end before the manifest's
        toSequence are Truncated, and a bundle without entries is never
        valid unless it is the origin of a fully retired chain.

        RetirementUnattested is not tampering either: the tool cannot read a
        host's anchor receipt format, so the time of a retirement is unproven
        here. Verify the receipt with the anchor's own tooling, or verify the
        chain from the database, where the access chain attests it.

        RangeRetired is not tampering: the bundle's range ends before the
        retirement it starts after, so no entry was checked. The status is
        "retired" and the exit code 1.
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
        string? retentionKeys = null;
        var minimum = new Dictionary<string, TimeSpan>(StringComparer.Ordinal);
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
                case "--minimum-retention":
                    if (
                        index + 1 >= args.Count
                        || !TryMinimum(
                            args[++index],
                            out string retentionClass,
                            out TimeSpan period
                        )
                    )
                    {
                        error =
                            "--minimum-retention needs <class>=<days>d, for example default=3653d.";
                        return false;
                    }
                    if (!minimum.TryAdd(retentionClass, period))
                    {
                        error =
                            "--minimum-retention is given twice for one class.";
                        return false;
                    }
                    break;
                case "--retention-keys":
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
                    if (
                        arg switch
                        {
                            "--keys" => keys,
                            "--checkpoints" => checkpoints,
                            _ => retentionKeys,
                        }
                        is not null
                    )
                    {
                        error = arg + " is given twice.";
                        return false;
                    }
                    if (arg == "--keys")
                    {
                        keys = value;
                    }
                    else if (arg == "--checkpoints")
                    {
                        checkpoints = value;
                    }
                    else
                    {
                        retentionKeys = value;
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
        parsed = new AuditArguments(bundle, keys, checkpoints, json)
        {
            RetentionKeysFile = retentionKeys,
            MinimumRetention = minimum,
        };
        return true;
    }

    // <class>=<days>d with a whole number of days from 1 to 36500; "default"
    // is the class of partitions without one.
    private static bool TryMinimum(
        string value,
        out string retentionClass,
        out TimeSpan period
    )
    {
        retentionClass = "";
        period = default;
        int equals = value.IndexOf('=', StringComparison.Ordinal);
        if (equals < 1 || !value.EndsWith('d'))
        {
            return false;
        }
        string name = value[..equals];
        if (
            !int.TryParse(
                value[(equals + 1)..^1],
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int days
            ) || days is < 1 or > 36500
        )
        {
            return false;
        }
        retentionClass = name == DefaultClass ? "" : name;
        if (
            retentionClass.Length > 0
            && AuditRetirements.RetentionClass(
                "Records:s0.c-x." + retentionClass
            ) != retentionClass
        )
        {
            return false;
        }
        period = TimeSpan.FromDays(days);
        return true;
    }
}
