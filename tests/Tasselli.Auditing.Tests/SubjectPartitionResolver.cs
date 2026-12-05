using Tasselli.Application.Auditing;

namespace Tasselli.Integrations.Tests;

public sealed partial class AccessChainTests
{
    internal sealed class SubjectPartitionResolver : IAuditPartitionResolver
    {
        public ValueTask<string> ResolveAsync(
            AuditPartitionRequest request,
            CancellationToken cancellationToken
        ) =>
            ValueTask.FromResult(
                request.SubjectKey is { } key ? "p-" + key[..8] : "default"
            );
    }
}
