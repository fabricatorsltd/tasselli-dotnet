using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Tasselli.Application.Mailing;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Erasure;
using Tasselli.Application.Security.OpenIdConnect;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Infrastructure.Mailing;

/// <summary>Trusted host configuration of the stored mailbox consents.</summary>
public sealed class MailboxGrantStoreOptions
{
    /// <summary>Renews a consent that was not renewed for this long, so that a mailbox nobody uses stays connected; 1 to 365 days, default 30 days. Null renews none.</summary>
    public TimeSpan? RenewIdleAfter { get; set; } = TimeSpan.FromDays(30);

    public override string ToString() => "[mailbox grant store options]";

    // The time of a renewal is stored once a day at most.
    internal bool IsValid() =>
        RenewIdleAfter is null
        || RenewIdleAfter >= TimeSpan.FromDays(1)
            && RenewIdleAfter <= TimeSpan.FromDays(365);
}

public static class MailboxGrantRegistration
{
    /// <summary>
    /// Stores the consents of connected mailboxes with EF Core: registers
    /// IMailboxGrantStore, IMailboxGrantWriter, a hosted pass that every five
    /// minutes revokes the consents of disconnected mailboxes and renews those
    /// nobody uses, and a subject erasure participant named
    /// tasselli.mailbox-grants. Apply ApplyTasselliMailboxGrants to TContext
    /// and generate your migration. With an ITenantDatabaseRouter it works on
    /// every database of the router, and each mailbox has to name its index.
    /// Start fails without AddTasselliMailboxProviders, an ISecretProtector,
    /// an IMailConnectionAuthority while RenewIdleAfter is set, and, without a
    /// router, an IDbContextFactory of a TContext that maps the tables. The
    /// first pass makes a key for each database. A consent saved before that
    /// makes it on a connection of its own: on SQLite this waits for a write
    /// transaction that the host has open and then fails, so let the first
    /// pass run, or call SaveAsync before the first write.
    /// </summary>
    public static IServiceCollection AddTasselliMailboxGrants<TContext>(
        this IServiceCollection services,
        Action<MailboxGrantStoreOptions>? configure = null
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services
            .AddOptions<MailboxGrantStoreOptions>()
            .Configure(options => configure?.Invoke(options))
            .Validate(
                options => options.IsValid(),
                "MailboxGrantStoreOptions.RenewIdleAfter must be 1 to 365 days, or null."
            )
            .Validate<IServiceProviderIsService>(
                (options, registered) =>
                    registered.IsService(typeof(ISecretProtector))
                    && registered.IsService(typeof(IProviderTokenRevocation))
                    && registered.IsService(typeof(IMailboxGrantRenewal))
                    && (
                        options.RenewIdleAfter is null
                        || registered.IsService(
                            typeof(IMailConnectionAuthority)
                        )
                    ),
                "AddTasselliMailboxGrants needs AddTasselliMailboxProviders, an ISecretProtector and, while RenewIdleAfter is set, an IMailConnectionAuthority."
            )
            .Validate<IServiceProvider>(
                (_, provider) => IsMapped<TContext>(provider),
                "AddTasselliMailboxGrants needs an ITenantDatabaseRouter, or an IDbContextFactory of a context that applies ApplyTasselliMailboxGrants."
            )
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton(provider => new MailboxGrantDatabases(
            provider.GetService<ITenantDatabaseRouter>(),
            async token =>
                await provider
                    .GetRequiredService<IDbContextFactory<TContext>>()
                    .CreateDbContextAsync(token)
        ));
        services.TryAddSingleton<MailboxGrantKey>();
        services.TryAddSingleton<MailboxGrantPass>();
        services.TryAddSingleton<IMailboxGrantStore, EfMailboxGrantStore>();
        services.TryAddSingleton<IMailboxGrantWriter, EfMailboxGrantWriter>();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<
                ISubjectErasureParticipant,
                MailboxGrantErasure
            >()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, MailboxGrantWorker>()
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, MailboxGrantKeyRecovery>(
                provider => new MailboxGrantKeyRecovery(
                    provider.GetRequiredService<MailboxGrantDatabases>(),
                    provider.GetRequiredService<ISecretProtector>
                )
            )
        );
        services.TryAddEnumerable(
            ServiceDescriptor.Scoped<IRecoveryStep, MailboxGrantRecovery>(
                provider => new MailboxGrantRecovery(
                    provider.GetRequiredService<MailboxGrantDatabases>(),
                    provider.GetRequiredService<ISecretProtector>,
                    provider.GetRequiredService<TimeProvider>(),
                    provider.GetService<ILogger<MailboxGrantRecovery>>()
                        ?? (ILogger)NullLogger.Instance
                )
            )
        );
        return services;
    }

    // Reads the model only; no connection is opened. The databases of a router
    // are looked at when the pass opens them.
    private static bool IsMapped<TContext>(IServiceProvider provider)
        where TContext : DbContext
    {
        if (provider.GetService<ITenantDatabaseRouter>() is not null)
        {
            return true;
        }
        if (
            provider.GetService<IDbContextFactory<TContext>>()
            is not { } factory
        )
        {
            return false;
        }
        using TContext context = factory.CreateDbContext();
        return MailboxGrantDatabase.IsMapped(context);
    }
}
