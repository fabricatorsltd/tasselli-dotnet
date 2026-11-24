namespace Fabricators.Detection.Drill;

// The drill run the current logical call belongs to. It is set only around
// a verified drill request and around the in-process steps of a run, and
// read by the signal writer decorator, which stamps Drill and the run id on
// every signal written inside it and clears both everywhere else.
internal static class DrillRunScope
{
    private static readonly AsyncLocal<Guid?> Run = new();

    public static Guid? Current => Run.Value;

    public static IDisposable Begin(Guid runId)
    {
        if (runId == Guid.Empty)
        {
            throw new ArgumentException(
                "A drill run needs an id.",
                nameof(runId)
            );
        }
        Guid? previous = Run.Value;
        Run.Value = runId;
        return new Restore(previous);
    }

    private sealed class Restore(Guid? previous) : IDisposable
    {
        public void Dispose() => Run.Value = previous;
    }
}
