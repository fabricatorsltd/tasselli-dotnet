namespace Fabricators.Detection.Drill.Tool;

internal static class Program
{
    public static int Main(string[] args)
    {
        Console.Error.WriteLine(
            "Usage: fab-drill run --url <base> --key-file <path> "
                + "[--run-id <guid>] [--timeout <seconds>]"
        );
        Console.Error.WriteLine(
            "The key is read from --key-file or FAB_DRILL_KEY, never from an argument."
        );
        return 2;
    }
}
