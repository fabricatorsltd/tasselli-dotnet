using System.Collections.Immutable;
using Fabricators.Application.Security.Detection;

namespace Fabricators.Detection.Signals;

// Routes every alert to every registered sink. Sink names are matched
// ordinally, the way the dispatcher resolves a delivery row's sink.
internal sealed class DefaultAlertRouter : ISecurityAlertRouter
{
    private readonly ImmutableArray<string> _names;

    public DefaultAlertRouter(IEnumerable<ISecurityAlertSink> sinks)
    {
        ArgumentNullException.ThrowIfNull(sinks);
        _names =
        [
            .. sinks.Select(sink => sink.Name).Distinct(StringComparer.Ordinal),
        ];
    }

    public ValueTask<ImmutableArray<string>> RouteAsync(
        SecurityAlert alert,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(_names);
}
