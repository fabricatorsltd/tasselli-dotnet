namespace Fabricators.Integrations.Tests;

// A statistical timing test: minutes of interleaved requests, so it runs
// only with FOUNDATION_TEST_TIMING=1 (dotnet test --filter Category=Timing).
internal sealed class TimingFactAttribute : FactAttribute
{
    public TimingFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("FOUNDATION_TEST_TIMING") != "1")
        {
            Skip =
                "Set FOUNDATION_TEST_TIMING=1 to run the timing tests (dotnet test --filter Category=Timing).";
        }
    }
}
