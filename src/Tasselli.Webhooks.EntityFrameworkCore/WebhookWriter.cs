using System.Buffers;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Tasselli.Application.Security.Secrets;
using Tasselli.Tenancy;

namespace Tasselli.Webhooks.EntityFrameworkCore;

/// <summary>
/// An event whose shape was checked and whose payload was written by
/// PrepareAsync, outside any transaction.
/// </summary>
public sealed class PreparedWebhookEvent
{
    /// <summary>The event.</summary>
    public WebhookEvent Event { get; }

    internal ReadOnlyMemory<byte> Payload { get; }

    internal PreparedWebhookEvent(
        WebhookEvent webhookEvent,
        ReadOnlyMemory<byte> payload
    )
    {
        Event = webhookEvent;
        Payload = payload;
    }

    /// <summary>Redacted.</summary>
    public override string ToString() => "[prepared webhook event]";
}

/// <summary>
/// Adds webhook messages to the caller's context inside the caller's
/// transaction; nothing is saved until the caller saves. A shape error throws
/// ArgumentException before anything is read; a context that is not the
/// scope's database throws WebhookException with Webhooks.WrongStore; a
/// source key already stored in the scope returns Duplicate with the stored
/// id. Source keys under "tasselli:" and types under "tasselli." are refused.
/// </summary>
public interface IWebhookWriter
{
    /// <summary>Validates the shape and writes the payload; reads nothing from the database.</summary>
    Task<PreparedWebhookEvent> PrepareAsync(
        WebhookEvent webhookEvent,
        CancellationToken cancellationToken = default
    );

    /// <summary>Adds the message and its subject rows to the context.</summary>
    Task<WebhookPublishResult> PublishAsync(
        PreparedWebhookEvent prepared,
        DbContext context,
        CancellationToken cancellationToken = default
    );

    /// <summary>Prepares and adds the event.</summary>
    Task<WebhookPublishResult> PublishAsync(
        WebhookEvent webhookEvent,
        DbContext context,
        CancellationToken cancellationToken = default
    );
}

/// <summary>Publishes in a context of its own, for a caller with no business transaction.</summary>
public interface IWebhookPublisher
{
    /// <summary>Saves in a context of its own; a source key race returns Duplicate.</summary>
    Task<WebhookPublishResult> PublishAndSaveAsync(
        WebhookEvent webhookEvent,
        CancellationToken cancellationToken = default
    );
}

// The protection scopes of the sealed values: bound to the authority, the
// database, and the row, so a value copied elsewhere does not open.
internal static class WebhookProtection
{
    // Data Protection also reports a key store it cannot reach as a
    // cryptographic error, with the store's failure inside. That says nothing
    // about the value, so the caller fails and tries again later. A malformed
    // value carries a format error at most.
    public static bool DoesNotOpen(CryptographicException error)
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

    public static SecretProtectionScope Message(
        string authority,
        short database,
        string messageId,
        string scope
    ) =>
        new(
            authority,
            [
                "message",
                database.ToString(CultureInfo.InvariantCulture),
                messageId,
                scope,
            ]
        );

    // Opens the payload of a message under the scope of its row. A message
    // stored by 0.39 or earlier has the earlier seal, without the scope, and
    // is read until its retention ends; a newer one never opens that way.
    public static byte[] OpenMessage(
        IBinarySecretProtector protector,
        WebhookOptions options,
        short database,
        string messageId,
        string scope,
        byte[] sealedPayload
    )
    {
        SecretProtectionScope bound = Message(
            options.ProtectionAuthority,
            database,
            messageId,
            scope
        );
        try
        {
            return protector.Unprotect(
                bound,
                sealedPayload,
                MaximumPayload(options)
            );
        }
        catch (CryptographicException error) when (DoesNotOpen(error))
        {
            return protector.Unprotect(
                bound with
                {
                    Purposes = bound.Purposes[..^1],
                },
                sealedPayload,
                MaximumPayload(options)
            );
        }
    }

    public static SecretProtectionScope Secret(
        string authority,
        short database,
        Guid subscriptionId,
        Guid secretId
    ) =>
        new(
            authority,
            [
                "secret",
                database.ToString(CultureInfo.InvariantCulture),
                subscriptionId.ToString("D"),
                secretId.ToString("D"),
            ]
        );

    public static SecretProtectionScope Excerpt(
        string authority,
        short database,
        Guid deliveryId,
        int number
    ) =>
        new(
            authority,
            [
                "excerpt",
                database.ToString(CultureInfo.InvariantCulture),
                deliveryId.ToString("D"),
                number.ToString(CultureInfo.InvariantCulture),
            ]
        );

    // The payload is the data, at most MaximumDataBytes, and the envelope.
    public static int MaximumPayload(WebhookOptions options) =>
        options.MaximumDataBytes + 512;
}

internal sealed class EfWebhookWriter(
    WebhookTypeRegistry registry,
    ITenantDatabaseRouter router,
    IBinarySecretProtector protector,
    IOptions<WebhookOptions> options,
    TimeProvider clock
) : IWebhookWriter
{
    // The envelope around the data.
    private const int BufferMargin = 256;

    // The depth the serializer allows the data, inside the envelope.
    private static readonly JsonWriterOptions PayloadWriter = new()
    {
        MaxDepth = 65,
    };

    public Task<PreparedWebhookEvent> PrepareAsync(
        WebhookEvent webhookEvent,
        CancellationToken cancellationToken = default
    ) => Task.FromResult(Prepare(webhookEvent));

    public Task<WebhookPublishResult> PublishAsync(
        PreparedWebhookEvent prepared,
        DbContext context,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(prepared);
        return PublishCoreAsync(prepared, context, cancellationToken);
    }

    public async Task<WebhookPublishResult> PublishAsync(
        WebhookEvent webhookEvent,
        DbContext context,
        CancellationToken cancellationToken = default
    ) =>
        await PublishCoreAsync(
            await PrepareAsync(webhookEvent, cancellationToken),
            context,
            cancellationToken
        );

    internal PreparedWebhookEvent Prepare(WebhookEvent webhookEvent)
    {
        ArgumentNullException.ThrowIfNull(webhookEvent);
        WebhookOptions settings = options.Value;
        if (
            !WebhookKeys.IsScope(webhookEvent.Scope)
            || !WebhookKeys.IsSourceKey(webhookEvent.SourceKey)
        )
        {
            throw Invalid(
                "Invalid scope or source key: a source key under \"tasselli:\" belongs to Tasselli."
            );
        }
        if (
            WebhookKeys.IsReservedType(webhookEvent.Type)
            || registry.Find(webhookEvent.Type) is null
        )
        {
            throw Invalid("The webhook type is not declared.");
        }
        if (
            webhookEvent.Data.ValueKind != JsonValueKind.Object
            || webhookEvent.SubjectKeys.IsDefault
            || webhookEvent.SubjectKeys.Length > WebhookKeys.MaximumSubjectKeys
            || !webhookEvent.SubjectKeys.All(WebhookKeys.IsSubjectKey)
        )
        {
            throw Invalid(
                "Data is a JSON object and SubjectKeys holds at most 8 valid keys."
            );
        }
        DateTimeOffset occurred = webhookEvent.OccurredAt ?? clock.GetUtcNow();
        // The raw text is about as long as what is written, and longer only by
        // its white space, so one buffer usually takes the whole payload.
        int raw = JsonMarshal.GetRawUtf8Value(webhookEvent.Data).Length;
        var buffer = new ArrayBufferWriter<byte>(
            Math.Min(raw, settings.MaximumDataBytes) + BufferMargin
        );
        using (var writer = new Utf8JsonWriter(buffer, PayloadWriter))
        {
            writer.WriteStartObject();
            writer.WriteString("type", webhookEvent.Type);
            writer.WriteString(
                "timestamp",
                occurred.UtcDateTime.ToString(
                    "yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
                    CultureInfo.InvariantCulture
                )
            );
            writer.WritePropertyName("data");
            long before = writer.BytesCommitted + writer.BytesPending;
            try
            {
                webhookEvent.Data.WriteTo(writer);
            }
            catch (InvalidOperationException error)
            {
                // Too deep, or text that is not valid UTF-16: the error the
                // serializer reports.
                throw new JsonException(error.Message, error);
            }
            if (
                writer.BytesCommitted + writer.BytesPending - before
                > settings.MaximumDataBytes
            )
            {
                throw Invalid("Data is larger than MaximumDataBytes.");
            }
            writer.WriteEndObject();
        }
        return new PreparedWebhookEvent(webhookEvent, buffer.WrittenMemory);
    }

    // The stored or added message with this source key in the scope.
    internal static async Task<string?> FindAsync(
        DbContext context,
        string scope,
        string sourceKey,
        CancellationToken cancellationToken
    )
    {
        string hash = WebhookSourceKeys.Hash(sourceKey);
        WebhookMessageRecord? added = context
            .ChangeTracker.Entries<WebhookMessageRecord>()
            .Where(entry => entry.State != EntityState.Deleted)
            .Select(entry => entry.Entity)
            .FirstOrDefault(row =>
                row.Scope == scope && row.SourceKeyHash == hash
            );
        if (added is not null)
        {
            return added.Id;
        }
        var found = await context
            .Set<WebhookMessageRecord>()
            .AsNoTracking()
            .Where(row => row.Scope == scope && row.SourceKeyHash == hash)
            .Select(row => new { row.Id, row.Scope })
            .FirstOrDefaultAsync(cancellationToken);
        // Where the database compares two scopes as equal, the unique key
        // refuses the message of the second one.
        return found is not null && WebhookScopes.Same(found.Scope, scope)
            ? found.Id
            : null;
    }

    private async Task<WebhookPublishResult> PublishCoreAsync(
        PreparedWebhookEvent prepared,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        WebhookEvent webhookEvent = prepared.Event;
        TenantDatabase database = await GuardAsync(
            webhookEvent.Scope,
            context,
            cancellationToken
        );
        string? stored = await FindAsync(
            context,
            webhookEvent.Scope,
            webhookEvent.SourceKey,
            cancellationToken
        );
        if (stored is not null)
        {
            WebhookTelemetry.Count(
                WebhookTelemetry.Published,
                "outcome",
                "duplicate"
            );
            return new WebhookPublishResult(stored, true);
        }
        WebhookOptions settings = options.Value;
        string id = "msg_" + Guid.NewGuid().ToString("N");
        byte[] sealedPayload = protector.Protect(
            WebhookProtection.Message(
                settings.ProtectionAuthority,
                database.Index,
                id,
                webhookEvent.Scope
            ),
            prepared.Payload.Span,
            WebhookProtection.MaximumPayload(settings)
        );
        WebhookMessageRecord.Add(
            context,
            new()
            {
                Id = id,
                Scope = webhookEvent.Scope,
                Type = webhookEvent.Type,
                SourceKey = webhookEvent.SourceKey,
                CreatedUtcTicks = clock.GetUtcNow().UtcTicks,
                State = WebhookMessageState.Pending,
                Sealed = sealedPayload,
            }
        );
        foreach (
            string subject in webhookEvent.SubjectKeys.Distinct(
                StringComparer.Ordinal
            )
        )
        {
            context
                .Set<WebhookMessageSubjectRecord>()
                .Add(new() { MessageId = id, SubjectKey = subject });
        }
        WebhookTelemetry.Count(WebhookTelemetry.Published, "outcome", "stored");
        return new WebhookPublishResult(id, false);
    }

    // The context must be the database the router names for the scope.
    private async Task<TenantDatabase> GuardAsync(
        string scope,
        DbContext context,
        CancellationToken cancellationToken
    )
    {
        short? index = await router.IndexOfAsync(context, cancellationToken);
        TenantDatabase? database = await router.ForScopeAsync(
            scope,
            cancellationToken
        );
        if (index is null || database is null || database.Index != index)
        {
            throw new WebhookException(WebhookErrors.WrongStore);
        }
        return database;
    }

    // A shape error is a programming error of the publisher.
    private static ArgumentException Invalid(string message) => new(message);
}

internal sealed class EfWebhookPublisher(
    IWebhookWriter writer,
    ITenantDatabaseRouter router
) : IWebhookPublisher
{
    public async Task<WebhookPublishResult> PublishAndSaveAsync(
        WebhookEvent webhookEvent,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(webhookEvent);
        PreparedWebhookEvent prepared = await writer.PrepareAsync(
            webhookEvent,
            cancellationToken
        );
        TenantDatabase database = await router.ForScopeAsync(
            webhookEvent.Scope,
            cancellationToken
        ) ?? throw new WebhookException(WebhookErrors.WrongStore);
        DbUpdateException? failure = null;
        await using (
            DbContext context = await router.OpenAsync(
                database,
                TenantDatabaseAccess.Application,
                cancellationToken
            )
        )
        {
            try
            {
                WebhookPublishResult result = await writer.PublishAsync(
                    prepared,
                    context,
                    cancellationToken
                );
                await context.SaveChangesAsync(cancellationToken);
                return result;
            }
            catch (DbUpdateException error)
            {
                // The unique key (scope, source key) lets one publisher win.
                failure = error;
            }
        }
        await using DbContext reader = await router.OpenAsync(
            database,
            TenantDatabaseAccess.Application,
            cancellationToken
        );
        string? stored = await EfWebhookWriter.FindAsync(
            reader,
            webhookEvent.Scope,
            webhookEvent.SourceKey,
            cancellationToken
        );
        if (stored is null)
        {
            System
                .Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                    failure!
                )
                .Throw();
        }
        return new WebhookPublishResult(stored!, true);
    }
}
