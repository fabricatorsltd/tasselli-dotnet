namespace Tasselli.Auditing.Tool;

// tasselli-audit: verifies an exported audit bundle with the same verifier the
// application uses, from the bundle file alone. No database, no network.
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
        return await AuditRunner.ExecuteAsync(
            args,
            Console.Out,
            Console.Error,
            interrupt.Token
        );
    }
}
