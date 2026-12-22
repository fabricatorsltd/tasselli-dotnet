using Tasselli.Application.Security.ActionLimits;
using Tasselli.Application.Security.Passwords;
using Tasselli.Authentication;
using Tasselli.Kernel.Common;

namespace Tasselli.Integrations.Tests;

// Admits every attempt; a release ends when the given task does.
internal sealed class ParallelLimiter(bool parallel, Task release)
    : IAuthenticationAttemptLimiter,
        IParallelRelease
{
    private readonly TaskCompletionSource _started = new(
        TaskCreationOptions.RunContinuationsAsynchronously
    );

    public Task Started => _started.Task;

    public bool ReleasesInParallel => parallel;

    public Task<Result> TryAcquireAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset now,
        CancellationToken cancellationToken
    ) => Task.FromResult(Result.Success());

    public Task ReleaseAsync(
        IReadOnlyList<ActionLimitKey> keys,
        DateTimeOffset acquiredAt,
        CancellationToken cancellationToken
    )
    {
        _started.TrySetResult();
        return release;
    }
}
