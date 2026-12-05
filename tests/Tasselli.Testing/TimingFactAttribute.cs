namespace Tasselli.Integrations.Tests;

// A statistical timing test: minutes of interleaved requests, so it runs
// only with TASSELLI_TEST_TIMING=1 (dotnet test --filter Category=Timing).
internal sealed class TimingFactAttribute : FactAttribute
{
    public TimingFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("TASSELLI_TEST_TIMING") != "1")
        {
            Skip =
                "Set TASSELLI_TEST_TIMING=1 to run the timing tests (dotnet test --filter Category=Timing).";
        }
    }
}
