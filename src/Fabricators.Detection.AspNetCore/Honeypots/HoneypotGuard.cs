using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace Fabricators.Detection.AspNetCore.Honeypots;

// Runs the endpoint conflict check once, after every endpoint is mapped
// (ApplicationStarted), and keeps the failure. Thread-safe; a request that
// arrives before the check runs it.
internal sealed class HoneypotGuard
{
    private readonly Lazy<InvalidOperationException?> _failure;

    // The stored conflict, or null.
    public InvalidOperationException? Failure => _failure.Value;

    public HoneypotGuard(
        HoneypotPaths paths,
        Func<IEnumerable<EndpointDataSource>> sources,
        IInlineConstraintResolver? constraints,
        ILogger logger
    )
    {
        _failure = new Lazy<InvalidOperationException?>(
            () =>
            {
                try
                {
                    paths.EnsureNoMappedEndpoint(sources(), constraints);
                    return null;
                }
                catch (InvalidOperationException exception)
                {
                    logger.LogCritical(
                        exception,
                        "Honeypot paths conflict with a mapped endpoint; every request fails."
                    );
                    return exception;
                }
            },
            LazyThreadSafetyMode.ExecutionAndPublication
        );
    }

    // Runs the check now.
    public void Verify() => _ = _failure.Value;
}
