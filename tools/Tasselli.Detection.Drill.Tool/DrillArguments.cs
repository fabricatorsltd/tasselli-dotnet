using System.Globalization;

namespace Tasselli.Detection.Drill.Tool;

// The parsed command line. A refusal names the option, never a value.
internal sealed record DrillArguments(
    Uri BaseUrl,
    string? KeyFile,
    Guid RunId,
    TimeSpan Timeout,
    bool IncludeStaffSteps
)
{
    public const string Usage = """
        Usage: tasselli-drill run --url <base-url> [--key-file <path>] [options]

        Runs the Tasselli security drill against a test environment and
        prints the report as JSON on stdout. Exit codes:
          0 every step passed or was skipped    3 no answer (network, TLS, timeout)
          1 at least one step failed            4 host refused the token (401)
          2 usage error, nothing was sent       5 drill gate closed or no route (404)
                                                6 any other answer

        Options:
          --url <base-url>      Base address of the host, https by default.
          --key-file <path>     File with the drill key (see below). When
                                absent the key is read from TASSELLI_DRILL_KEY.
          --run-id <guid>       Run id; a new one by default.
          --timeout <seconds>   Total time to wait, 1 to 3600, default 600. A run
                                lasts about three times the host's
                                DrillOptions.DeliveryTimeout plus cleanup.
          --skip-staff-steps    Skip the staff reset and impersonation steps.
          --allow-http          Allow http, for localhost, 127.0.0.1 and ::1 only.
          -h, --help            Show this text.

        Key: the bytes the host configured as DrillOptions.Key (at least 32),
        written as hex or base64 text, whitespace ignored (wrapped lines are
        fine), with an optional "hex:" or "base64:" prefix. It is never
        accepted as an argument. The drill runs only in a test
        environment; never give this tool a production host.
        """;

    public static bool TryParse(
        IReadOnlyList<string> args,
        out DrillArguments? parsed,
        out string? error,
        out bool help
    )
    {
        parsed = null;
        error = null;
        help = false;
        if (args.Count == 0)
        {
            error = "A command is required: run.";
            return false;
        }
        if (args.Any(arg => arg is "-h" or "--help" or "-?"))
        {
            help = true;
            return true;
        }
        if (args[0] != "run")
        {
            error = "Unknown command: " + Shown(args[0]) + ".";
            return false;
        }
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        bool skipStaff = false;
        bool allowHttp = false;
        for (int i = 1; i < args.Count; i++)
        {
            string name = args[i];
            switch (name)
            {
                case "--skip-staff-steps":
                    skipStaff = true;
                    break;
                case "--allow-http":
                    allowHttp = true;
                    break;
                case "--url" or "--key-file" or "--run-id" or "--timeout":
                    if (i + 1 >= args.Count)
                    {
                        error = name + " needs a value.";
                        return false;
                    }
                    if (!values.TryAdd(name, args[++i]))
                    {
                        error = name + " is given twice.";
                        return false;
                    }
                    break;
                default:
                    error = name.StartsWith("--key", StringComparison.Ordinal)
                        ? "The key is never an argument: use --key-file or "
                            + "TASSELLI_DRILL_KEY."
                        : "Unknown option: " + Shown(name) + ".";
                    return false;
            }
        }
        if (
            !TryUrl(
                values.GetValueOrDefault("--url"),
                allowHttp,
                out Uri? baseUrl,
                out error
            )
            || !TryRunId(
                values.GetValueOrDefault("--run-id"),
                out Guid run,
                out error
            )
            || !TryTimeout(
                values.GetValueOrDefault("--timeout"),
                out TimeSpan wait,
                out error
            )
        )
        {
            return false;
        }
        parsed = new DrillArguments(
            baseUrl!,
            values.GetValueOrDefault("--key-file"),
            run,
            wait,
            !skipStaff
        );
        return true;
    }

    public override string ToString() => "[drill arguments]";

    private static bool TryUrl(
        string? value,
        bool allowHttp,
        out Uri? url,
        out string? error
    )
    {
        url = null;
        error = null;
        if (value is null)
        {
            error = "--url is required.";
            return false;
        }
        if (
            !Uri.TryCreate(value, UriKind.Absolute, out Uri? parsed)
            || parsed.Scheme is not ("http" or "https")
            || parsed.UserInfo.Length > 0
            || parsed.Query.Length > 0
            || parsed.Fragment.Length > 0
        )
        {
            error =
                "--url must be an absolute http or https address with no "
                + "credentials, query or fragment.";
            return false;
        }
        if (parsed.Scheme == "http")
        {
            if (!allowHttp)
            {
                error =
                    "http is refused: use https, or --allow-http on localhost.";
                return false;
            }
            if (!parsed.IsLoopback)
            {
                error = "--allow-http works for localhost addresses only.";
                return false;
            }
        }
        url = parsed;
        return true;
    }

    private static bool TryRunId(string? value, out Guid run, out string? error)
    {
        run = Guid.NewGuid();
        error = null;
        if (value is null)
        {
            return true;
        }
        if (!Guid.TryParse(value, out run) || run == Guid.Empty)
        {
            error = "--run-id must be a non-empty GUID.";
            return false;
        }
        return true;
    }

    private static bool TryTimeout(
        string? value,
        out TimeSpan timeout,
        out string? error
    )
    {
        timeout = TimeSpan.FromSeconds(600);
        error = null;
        if (value is null)
        {
            return true;
        }
        if (
            !int.TryParse(
                value,
                NumberStyles.None,
                CultureInfo.InvariantCulture,
                out int seconds
            ) || seconds is < 1 or > 3600
        )
        {
            error = "--timeout must be a whole number of seconds, 1 to 3600.";
            return false;
        }
        timeout = TimeSpan.FromSeconds(seconds);
        return true;
    }

    // Only the option name: a value after "=" could be a key.
    private static string Shown(string argument)
    {
        int equals = argument.IndexOf('=', StringComparison.Ordinal);
        string name = equals < 0 ? argument : argument[..equals];
        return name.Length > 32
            ? string.Concat(name.AsSpan(0, 32), "...")
            : name;
    }
}
