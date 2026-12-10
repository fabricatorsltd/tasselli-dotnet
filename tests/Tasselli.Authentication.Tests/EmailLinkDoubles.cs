using System.Collections.Concurrent;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;

namespace Tasselli.Integrations.Tests;

public sealed partial class EmailLinkLoginTests
{
    internal sealed class LinkMailer : IEmailLinkLoginMailer
    {
        public ConcurrentQueue<EmailLoginLink> Links { get; } = new();

        public Task SendAsync(
            EmailLoginLink link,
            CancellationToken cancellationToken
        )
        {
            Links.Enqueue(link);
            return Task.CompletedTask;
        }
    }

    // Runs Act on each send: a transport that fails, or one that takes
    // time on the host's clock.
    internal sealed class ActingMailer : IEmailLinkLoginMailer
    {
        private int _calls;

        public Action? Act { get; set; }

        public int Calls => Volatile.Read(ref _calls);

        public Task SendAsync(
            EmailLoginLink link,
            CancellationToken cancellationToken
        )
        {
            Interlocked.Increment(ref _calls);
            Act?.Invoke();
            return Task.CompletedTask;
        }
    }

    internal sealed class RecordingHook : IPostLoginHook
    {
        public ConcurrentQueue<PostLoginContext> Logins { get; } = new();

        public Task OnLoginAsync(
            PostLoginContext context,
            CancellationToken cancellationToken
        )
        {
            Logins.Enqueue(context);
            return Task.CompletedTask;
        }
    }
}
