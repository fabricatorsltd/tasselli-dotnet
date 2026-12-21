using System.Collections.Concurrent;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Security.Passwords;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication;
using Tasselli.Authentication.EntityFrameworkCore;

namespace Tasselli.Integrations.Tests;

internal sealed class RecordingMailer : IPasswordResetMailer
{
    private int _attempts;

    public ConcurrentQueue<PasswordResetLink> Links { get; } = new();

    public Exception? Failure { get; set; }

    public int Attempts => Volatile.Read(ref _attempts);

    public Task SendAsync(
        PasswordResetLink link,
        CancellationToken cancellationToken
    )
    {
        Interlocked.Increment(ref _attempts);
        if (Failure is { } failure)
        {
            throw failure;
        }
        Links.Enqueue(link);
        return Task.CompletedTask;
    }
}

// Answers 8 for anonymous checks and SubjectMinimum once a subject is known.
internal sealed class SubjectPolicyProvider : IIdentityPolicyProvider
{
    public int SubjectMinimum { get; set; } = 12;
    public List<AuthenticationSubject?> Calls { get; } = [];

    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        Calls.Add(context.Subject);
        return ValueTask.FromResult(
            new PasswordPolicy(
                context.Subject is null ? 8 : SubjectMinimum,
                128
            )
        );
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    ) => ValueTask.FromResult(new MfaPolicy());
}

// LoginResolver whose ResolveSubjectAsync can fail, as a resolver whose
// database is down.
internal sealed class FailingSubjectResolver : IAuthenticationAccountResolver
{
    public LoginResolver Logins { get; } = new();

    public bool FailSubject { get; set; }

    public Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) => Logins.FindByLoginAsync(login, cancellationToken);

    public Task<AccountResolution?> ResolveLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) => Logins.ResolveLoginAsync(login, cancellationToken);

    public Task<AccountResolution?> ResolveSubjectAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    ) =>
        FailSubject
            ? throw new TimeoutException()
            : Logins.ResolveSubjectAsync(subject, cancellationToken);
}

internal class FindOnlyResolver : IAuthenticationAccountResolver
{
    public Task<AuthenticationSubject?> FindByLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) => Task.FromResult<AuthenticationSubject?>(null);
}

// Overrides ResolveLoginAsync and keeps the default ResolveSubjectAsync.
internal sealed class ResetLoginOnlyResolver
    : FindOnlyResolver,
        IAuthenticationAccountResolver
{
    public Task<AccountResolution?> ResolveLoginAsync(
        string login,
        CancellationToken cancellationToken
    ) => Task.FromResult<AccountResolution?>(null);
}

internal sealed class CountingPolicyProvider : IIdentityPolicyProvider
{
    public ConcurrentQueue<(
        string Kind,
        AuthenticationSubject? Subject
    )> Calls { get; } = new();

    public ValueTask<PasswordPolicy> GetPasswordPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        Calls.Enqueue(("password", context.Subject));
        return ValueTask.FromResult(new PasswordPolicy(12, 128));
    }

    public ValueTask<MfaPolicy> GetMfaPolicyAsync(
        IdentityPolicyContext context,
        CancellationToken cancellationToken
    )
    {
        Calls.Enqueue(("mfa", context.Subject));
        return ValueTask.FromResult(new MfaPolicy());
    }
}

internal sealed class ResetFixture : IAsyncDisposable
{
    public StoreCommands IntentCommands { get; } = new();
    public PrimitivesFixture Intents { get; }
    public RecordingMailer Mailer { get; } = new();
    public SessionPrincipalSource Principals { get; }
    public PasswordFixture F { get; }

    public PasswordResetService Reset =>
        F.Services.GetRequiredService<PasswordResetService>();

    public ResetFixture(
        Action<PasswordCredentialOptions>? configure = null,
        Action<IServiceCollection>? more = null
    )
    {
        Intents = new(interceptors: [IntentCommands]);
        Principals = new(new("cloud", TestUserIds.Of("user-1")));
        F = new PasswordFixture(
            configure: options =>
            {
                options.ResetEnabled = true;
                options.ResetMinimumDuration = TimeSpan.Zero;
                configure?.Invoke(options);
            },
            more: services =>
            {
                AddResetServices(services, Intents, Mailer);
                services.AddSingleton<ISessionPrincipalSource>(Principals);
                more?.Invoke(services);
            }
        );
    }

    public static void AddResetServices(
        IServiceCollection services,
        PrimitivesFixture intents,
        IPasswordResetMailer mailer
    )
    {
        services.AddSingleton<IDbContextFactory<PrimitivesContext>>(intents);
        services.AddTasselliOneTimeIntentStore<PrimitivesContext>();
        services.AddTasselliOneTimeIntents();
        services.AddSingleton(mailer);
        services.AddInteractiveSessions(options =>
        {
            options.Authority = "cloud";
            options.ApplicationId = "test-product";
        });
    }

    public async Task InitializeAsync()
    {
        await F.InitializeAsync();
        await Intents.InitializeAsync();
    }

    // Every scalar of every row both stores hold, for checks that mail
    // context never reaches storage.
    public async Task<string> StoredTextAsync()
    {
        var text = new System.Text.StringBuilder();
        await using PasswordContext passwords = F.Factory.CreateDbContext();
        await using PrimitivesContext intents = Intents.CreateDbContext();
        foreach (DbContext context in new DbContext[] { passwords, intents })
        {
            foreach (
                Microsoft.EntityFrameworkCore.Metadata.IEntityType type in context
                    .Model.GetEntityTypes()
                    .Where(type => !type.HasSharedClrType && !type.IsOwned())
            )
            {
                var rows =
                    (IQueryable<object>)
                        typeof(DbContext)
                            .GetMethod(nameof(DbContext.Set), Type.EmptyTypes)!
                            .MakeGenericMethod(type.ClrType)
                            .Invoke(context, null)!;
                foreach (object row in await rows.ToListAsync())
                {
                    foreach (
                        Microsoft.EntityFrameworkCore.Metadata.IProperty property in type.GetProperties()
                    )
                    {
                        text.Append(property.PropertyInfo?.GetValue(row))
                            .Append('\n');
                    }
                }
            }
        }
        return text.ToString();
    }

    public async ValueTask DisposeAsync()
    {
        await F.DisposeAsync();
        await Intents.DisposeAsync();
    }
}
