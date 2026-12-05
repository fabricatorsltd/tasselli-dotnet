using System.Collections.Concurrent;
using Tasselli.Application.Security.Detection;

namespace Tasselli.Integrations.Tests;

public sealed partial class AlertDispatcherTests
{
    internal sealed class ScriptedSink(string name) : ISecurityAlertSink
    {
        public string Name { get; } = name;

        public ConcurrentQueue<SecurityAlert> Attempts { get; } = new();

        public ConcurrentQueue<SecurityAlert> Delivered { get; } = new();

        public Action<SecurityAlert>? Behavior { get; set; }

        public Func<SecurityAlert, Task>? BehaviorAsync { get; set; }

        public async Task DeliverAsync(
            SecurityAlert alert,
            CancellationToken cancellationToken
        )
        {
            Attempts.Enqueue(alert);
            Behavior?.Invoke(alert);
            if (BehaviorAsync is { } behavior)
            {
                await behavior(alert);
            }
            Delivered.Enqueue(alert);
        }
    }
}
