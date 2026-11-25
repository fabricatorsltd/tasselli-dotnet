namespace Fabricators.Detection.Drill.Tool;

// fab-drill: runs the Foundation security drill against a test environment
// through its drill route, with HttpClient as the only dependency. The key
// comes from a file or FAB_DRILL_KEY, never from an argument value, and
// nothing derived from it is ever printed.
internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        using var interrupt = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            interrupt.Cancel();
        };
        return await DrillRunner.ExecuteAsync(
            args,
            Environment.GetEnvironmentVariable,
            Console.Out,
            Console.Error,
            interrupt.Token
        );
    }
}
