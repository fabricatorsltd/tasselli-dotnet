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
