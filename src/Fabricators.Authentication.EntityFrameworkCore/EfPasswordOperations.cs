using Fabricators.Application.Security.Passwords;
using Fabricators.Application.Security.StrongAuthentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace Fabricators.Authentication.EntityFrameworkCore;

public sealed partial class EfStrongAuthenticationStore<TContext>
    : IPasswordCredentialStore
    where TContext : DbContext
{
    private const int MaximumHashLength = 512;

    async Task<PasswordCredential?> IPasswordCredentialStore.ReadAsync(
        AuthenticationSubject subject,
        CancellationToken cancellationToken
    )
    {
        string key = AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        AuthenticationPasswordRecord? row = await context
            .Set<AuthenticationPasswordRecord>()
            .AsNoTracking()
            .SingleOrDefaultAsync(
                value => value.AccountKey == key,
                cancellationToken
            );
        return row is null
            ? null
            : new(
                subject,
                UnprotectHash(row),
                row.Version,
                Instant(row.UpdatedUtcTicks)
            );
    }

    public async Task<PasswordWriteStatus> WriteAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(write);
        string key = AuthenticationRules.SubjectKey(write.Subject);
        AuthenticationRules.Text(write.Hash, MaximumHashLength);
        if (write.ActorKey is { } actor)
        {
            AuthenticationRules.ActorKey(actor);
        }
        if (
            !Enum.IsDefined(write.Kind)
            || !Enum.IsDefined(write.SessionEffect)
            || write.Kind == PasswordWriteKind.Rehash
                && (
                    write.ExpectedPasswordVersion is null
                    || write.ExpectedHash is null
                )
        )
        {
            throw new ArgumentException(
                "Invalid password write.",
                nameof(write)
            );
        }
        if (write.Kind != PasswordWriteKind.Rehash)
        {
            // The password row needs its account row; a rehash implies one.
            await EnsureAccountAsync(write, cancellationToken);
        }
        return await SessionTransactionAsync(
            async context =>
            {
                AuthenticationAccountRecord row = await LockAccountAsync(
                    context,
                    key,
                    cancellationToken
                );
                AuthenticationAccount account = DecodeAccount(row);
                if (
                    write.ExpectedCredentialVersion is { } expected
                    && expected != account.CredentialVersion
                )
                {
                    return PasswordWriteStatus.Conflict;
                }
                AuthenticationPasswordRecord? password = await context
                    .Set<AuthenticationPasswordRecord>()
                    .SingleOrDefaultAsync(
                        value => value.AccountKey == key,
                        cancellationToken
                    );
                string? current = password is null
                    ? null
                    : UnprotectHash(password);
                bool changesCredential;
                string eventCode;
                switch (write.Kind)
                {
                    case PasswordWriteKind.Rehash:
                        if (
                            password is null
                            || password.Version != write.ExpectedPasswordVersion
                            || current != write.ExpectedHash
                        )
                        {
                            return PasswordWriteStatus.Conflict;
                        }
                        changesCredential = false;
                        eventCode = "Authentication.PasswordRehashed";
                        break;
                    case PasswordWriteKind.Import:
                        if (current == write.Hash)
                        {
                            return PasswordWriteStatus.Unchanged;
                        }
                        if (current is not null && write.OnlyIfAbsent)
                        {
                            return PasswordWriteStatus.Present;
                        }
                        // Filling an empty slot leaves outstanding proofs,
                        // elevations and reset links valid.
                        changesCredential = current is not null;
                        eventCode = "Authentication.PasswordImported";
                        break;
                    case PasswordWriteKind.Reset:
                        changesCredential = true;
                        eventCode = "Authentication.PasswordReset";
                        break;
                    default:
                        changesCredential = true;
                        eventCode = "Authentication.PasswordSet";
                        break;
                }
                if (password is null)
                {
                    password = new() { AccountKey = key, Version = 0 };
                    context.Add(password);
                }
                else
                {
                    password.Version = checked(password.Version + 1);
                }
                password.ProtectedHash = protector.Protect(
                    "password:" + key,
                    write.Hash
                );
                password.UpdatedUtcTicks = write.Now.UtcTicks;
                if (changesCredential)
                {
                    WriteAccount(
                        row,
                        account with
                        {
                            CredentialVersion = checked(
                                account.CredentialVersion + 1
                            ),
                            SecurityVersion =
                                write.SessionEffect
                                == FactorChangeSessionEffect.RevokeAll
                                    ? checked(account.SecurityVersion + 1)
                                    : account.SecurityVersion,
                            Completions = [],
                        }
                    );
                }
                context.Add(
                    Audit(
                        write.Subject.Authority,
                        key,
                        eventCode,
                        write.Now,
                        write.ActorKey
                    )
                );
                await context.SaveChangesAsync(cancellationToken);
                return PasswordWriteStatus.Written;
            },
            cancellationToken
        );
    }

    public async Task RecordRejectionAsync(
        string authority,
        AuthenticationSubject? subject,
        DateTimeOffset now,
        CancellationToken cancellationToken
    )
    {
        AuthenticationRules.Text(authority, 128);
        string? key = subject is null
            ? null
            : AuthenticationRules.SubjectKey(subject);
        await using TContext context = await factory.CreateDbContextAsync(
            cancellationToken
        );
        context.Add(
            Audit(authority, key, "Authentication.PasswordRejected", now)
        );
        await context.SaveChangesAsync(cancellationToken);
    }

    private async Task EnsureAccountAsync(
        PasswordWrite write,
        CancellationToken cancellationToken
    )
    {
        // A competing insert makes the commit return false; the row exists
        // either way.
        if (await ReadAsync(write.Subject, cancellationToken) is null)
        {
            await TryCommitAsync(
                new(
                    AuthenticationRules.Empty(write.Subject),
                    -1,
                    null,
                    write.Now,
                    1,
                    "Authentication.SubjectInitialized"
                )
                {
                    ActorKey = write.ActorKey,
                },
                cancellationToken
            );
        }
    }

    private string UnprotectHash(AuthenticationPasswordRecord row) =>
        protector.Unprotect("password:" + row.AccountKey, row.ProtectedHash);
}

public static class PasswordStoreRegistration
{
    /// <summary>
    /// The password store on the strong authentication tables, plus an
    /// attempt limiter that commits in its own transaction. Apply
    /// AuthenticationPasswordConfiguration and ActionLimitConfiguration to
    /// TContext, and call AddFoundationActionLimiter for the partition key.
    /// </summary>
    public static IServiceCollection AddFoundationPasswordStore<TContext>(
        this IServiceCollection services
    )
        where TContext : DbContext
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddScoped<
            IPasswordCredentialStore,
            EfStrongAuthenticationStore<TContext>
        >();
        services.TryAddScoped<IAuthenticationAttemptLimiter>(
            provider => new EfAuthenticationAttemptLimiter<TContext>(
                provider.GetRequiredService<IDbContextFactory<TContext>>(),
                provider
                    .GetRequiredService<IOptions<ActionLimiterOptions>>()
                    .Value
            )
        );
        return services;
    }
}
