using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using Microsoft.Extensions.Logging;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The reseal of a scope's signing secrets, one subscription at a time: at most
// a few rows per transaction, locked in the order every secret change takes,
// and one audit entry keyed by the subscription like the other changes.
internal sealed partial class EfWebhookSubscriptions : IWebhookSecretResealer
{
    public async Task<WebhookSecretReseal> ResealAsync(
        string scope,
        CancellationToken cancellationToken
    )
    {
        (DbContext context, TenantDatabase database) = await OpenAsync(
            scope,
            cancellationToken
        );
        await using (context)
        {
            // A subscription created after this read is sealed by the current
            // protector already.
            Guid[] ids = await context
                .Set<WebhookSubscriptionRecord>()
                .AsNoTracking()
                .Where(row => row.Scope == scope)
                .OrderBy(row => row.Id)
                .Select(row => row.Id)
                .ToArrayAsync(cancellationToken);
            int resealed = 0;
            int unreadable = 0;
            foreach (Guid id in ids)
            {
                WebhookSecretReseal done = await WebhookStrategy.RunAsync(
                    context,
                    () =>
                        ResealSubscriptionAsync(
                            context,
                            database.Index,
                            scope,
                            id,
                            cancellationToken
                        )
                );
                resealed += done.Resealed;
                unreadable += done.Unreadable;
            }
            return new WebhookSecretReseal(resealed, unreadable);
        }
    }

    private async Task<WebhookSecretReseal> ResealSubscriptionAsync(
        DbContext context,
        short database,
        string scope,
        Guid id,
        CancellationToken cancellationToken
    )
    {
        context.ChangeTracker.Clear();
        long now = Now();
        // An expired secret never signs again and maintenance deletes it, so
        // it needs no key.
        WebhookSecretRecord[] secrets = await context
            .Set<WebhookSecretRecord>()
            .AsNoTracking()
            .Where(row =>
                row.SubscriptionId == id
                && row.Scope == scope
                && (row.ExpiresUtcTicks == null || row.ExpiresUtcTicks > now)
            )
            .OrderBy(row => row.Id)
            .ToArrayAsync(cancellationToken);
        // The protector may read its keys from a store, so it runs before the
        // transaction and holds no lock.
        var replacements = new List<(Guid Id, string Read, string Sealed)>();
        int unreadable = 0;
        foreach (WebhookSecretRecord secret in secrets)
        {
            if (Reseal(database, secret) is { } value)
            {
                replacements.Add((secret.Id, secret.Protected, value));
            }
            else
            {
                unreadable++;
            }
        }
        if (replacements.Count == 0)
        {
            return new WebhookSecretReseal(0, unreadable);
        }
        await using IDbContextTransaction transaction =
            await context.Database.BeginTransactionAsync(cancellationToken);
        try
        {
            await LockAsync(context, scope, id, cancellationToken);
        }
        catch (WebhookException error)
            when (error.Code == WebhookErrors.NotFound)
        {
            // Deleted since the read, with its secrets.
            return new WebhookSecretReseal(0, 0);
        }
        int resealed = 0;
        foreach ((Guid secretId, string read, string value) in replacements)
        {
            // Only the sealed value changes, and only while it is the one that
            // was read: an expiry set meanwhile stays, and a row deleted or
            // resealed meanwhile is left alone. Two sealed values never differ
            // only in case, so the collation of the column does not matter.
            resealed += await context
                .Set<WebhookSecretRecord>()
                .Where(row =>
                    row.Id == secretId
                    && row.SubscriptionId == id
                    && row.Scope == scope
                    && row.Protected == read
                )
                .ExecuteUpdateAsync(
                    update => update.SetProperty(row => row.Protected, value),
                    cancellationToken
                );
        }
        if (resealed > 0)
        {
            await WebhookAudit.AppendAsync(
                runtime.Ports,
                context,
                "webhooks.secrets-resealed",
                id.ToString("D"),
                AuditAction.Modified,
                [
                    WebhookAudit.Change("resealed", null, resealed),
                    WebhookAudit.Change("unreadable", null, unreadable),
                ],
                system: false,
                cancellationToken
            );
            await context.SaveChangesAsync(cancellationToken);
            await transaction.CommitAsync(cancellationToken);
        }
        return new WebhookSecretReseal(resealed, unreadable);
    }

    // The secret sealed again, or null when it does not open.
    private string? Reseal(short database, WebhookSecretRecord secret)
    {
        SecretProtectionScope protection = WebhookProtection.Secret(
            runtime.Options.ProtectionAuthority,
            database,
            secret.SubscriptionId,
            secret.Id
        );
        string? text = null;
        if (secret.Protected.Length > 0)
        {
            try
            {
                text = runtime.Secrets.Unprotect(protection, secret.Protected);
            }
            catch (CryptographicException error) when (DoesNotOpen(error))
            {
                // Counted below.
            }
        }
        if (text is null)
        {
            runtime.Logger.LogError(
                "Webhook secret {SecretId} of subscription {SubscriptionId} on database {Index} did not open.",
                secret.Id,
                secret.SubscriptionId,
                database
            );
            return null;
        }
        return runtime.Secrets.Protect(protection, text);
    }

    // Data Protection also reports a key store it cannot reach as a
    // cryptographic error, with the store's failure inside. That says nothing
    // about the secret, so it fails the call. A malformed value carries a
    // format error at most.
    private static bool DoesNotOpen(CryptographicException error)
    {
        for (
            Exception? inner = error.InnerException;
            inner is not null;
            inner = inner.InnerException
        )
        {
            if (inner is not (CryptographicException or FormatException))
            {
                return false;
            }
        }
        return true;
    }
}
