using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Recovery;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// Reads the newest signing secrets and payloads before anything changes: a
// key ring that is too old fails on those first. It writes nothing. The two
// have a protector each, so either of them with no readable row fails.
internal sealed class WebhookKeysRecovery(
    Func<CancellationToken, ValueTask<DbContext>> open,
    ITenantDatabaseRouter router,
    ISecretProtector secrets,
    IBinarySecretProtector payloads,
    IOptions<WebhookOptions> options,
    TimeProvider clock
) : IRecoveryStep, IRecoveryTables
{
    private const int Sample = 100;

    public string Name => "tasselli.webhooks.keys";

    public RecoveryStage Stage => RecoveryStage.Keys;

    public async ValueTask<bool> AppliesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return context.Model.FindEntityType(typeof(WebhookSecretRecord))
            is not null;
    }

    public async ValueTask<string[]> TablesAsync(
        CancellationToken cancellationToken
    )
    {
        await using DbContext context = await open(cancellationToken);
        return
        [
            .. new[]
            {
                typeof(WebhookSecretRecord),
                typeof(WebhookMessageRecord),
            }
                .Select(type =>
                    context
                        .Model.FindEntityType(type)
                        ?.GetSchemaQualifiedTableName()
                )
                .OfType<string>(),
        ];
    }

    public async Task<RecoveryStepResult> RunAsync(
        RecoveryContext context,
        CancellationToken cancellationToken
    )
    {
        await using DbContext database = await open(cancellationToken);
        await context.ContinueAsync(cancellationToken);
        (int Read, int Unreadable) signing = await SecretsAsync(
            database,
            cancellationToken
        );
        await context.ContinueAsync(cancellationToken);
        (int Read, int Unreadable) messages = await MessagesAsync(
            database,
            cancellationToken
        );
        RecoveryStepResult result = RecoveryWork.Result(
            context,
            ("read", signing.Read + messages.Read),
            ("unreadable", signing.Unreadable + messages.Unreadable)
        );
        bool lost =
            signing is { Read: 0, Unreadable: > 0 }
            || messages is { Read: 0, Unreadable: > 0 };
        return lost && !context.Request.AcceptUnreadableKeys
            ? result with
            {
                Outcome = RecoveryOutcome.Failed,
            }
            : result;
    }

    // An expired secret never signs again, so it needs no key.
    private async Task<(int Read, int Unreadable)> SecretsAsync(
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        long now = clock.GetUtcNow().UtcTicks;
        WebhookSecretRecord[] rows = await database
            .Set<WebhookSecretRecord>()
            .AsNoTracking()
            .Where(row =>
                row.ExpiresUtcTicks == null || row.ExpiresUtcTicks > now
            )
            .OrderByDescending(row => row.CreatedUtcTicks)
            .Take(Sample)
            .ToArrayAsync(cancellationToken);
        int read = 0;
        foreach (WebhookSecretRecord row in rows)
        {
            if (Opens(row))
            {
                read++;
            }
        }
        return (read, rows.Length - read);
    }

    private bool Opens(WebhookSecretRecord row)
    {
        if (row.Protected.Length == 0)
        {
            return false;
        }
        try
        {
            secrets.Unprotect(
                WebhookProtection.Secret(
                    options.Value.ProtectionAuthority,
                    router.AccountDatabase.Index,
                    row.SubscriptionId,
                    row.Id
                ),
                row.Protected
            );
            return true;
        }
        catch (CryptographicException error)
            when (WebhookProtection.DoesNotOpen(error))
        {
            return false;
        }
    }

    // One payload at a time: each can be a megabyte.
    private async Task<(int Read, int Unreadable)> MessagesAsync(
        DbContext database,
        CancellationToken cancellationToken
    )
    {
        DbSet<WebhookMessageRecord> set = database.Set<WebhookMessageRecord>();
        string[] ids = await set.OrderByDescending(row => row.CreatedUtcTicks)
            .Select(row => row.Id)
            .Take(Sample)
            .ToArrayAsync(cancellationToken);
        int read = 0;
        foreach (string id in ids)
        {
            WebhookMessageRecord row = await set.AsNoTracking()
                .SingleAsync(item => item.Id == id, cancellationToken);
            try
            {
                CryptographicOperations.ZeroMemory(
                    WebhookProtection.OpenMessage(
                        payloads,
                        options.Value,
                        router.AccountDatabase.Index,
                        row.Id,
                        row.Scope,
                        row.Sealed
                    )
                );
                read++;
            }
            catch (CryptographicException error)
                when (WebhookProtection.DoesNotOpen(error)) { }
        }
        return (read, ids.Length - read);
    }
}
