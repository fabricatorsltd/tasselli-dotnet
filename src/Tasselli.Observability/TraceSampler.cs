using System.Diagnostics;
using OpenTelemetry.Trace;

namespace Tasselli.Observability;

// Parent based with a trace id ratio at the root. Without HTTP
// instrumentation ASP.NET Core still starts a request activity of its own,
// with no source and no sampling decision: local and never recorded, so a
// parent based sampler dropped every span under it. Such a parent counts as a
// root when it has no parent itself; with a parent, its flags are honored.
internal sealed class TraceSampler : Sampler
{
    private readonly Sampler root;
    private readonly Sampler parentBased;

    public TraceSampler(double ratio)
    {
        root = new TraceIdRatioBasedSampler(ratio);
        parentBased = new ParentBasedSampler(root);
    }

    public override SamplingResult ShouldSample(
        in SamplingParameters samplingParameters
    )
    {
        ActivityContext parent = samplingParameters.ParentContext;
        return
            parent.TraceId != default
            && !parent.IsRemote
            && (parent.TraceFlags & ActivityTraceFlags.Recorded) == 0
            && Activity.Current is { } current
            && current.SpanId == parent.SpanId
            && current.Source.Name.Length == 0
            && current.Parent is null
            && current.ParentSpanId == default
            ? root.ShouldSample(samplingParameters)
            : parentBased.ShouldSample(samplingParameters);
    }
}
