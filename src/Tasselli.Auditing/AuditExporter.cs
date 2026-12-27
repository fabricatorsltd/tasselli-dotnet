using System.Globalization;
using System.Reflection;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Kernel.Common;

namespace Tasselli.Auditing;

public enum AuditExportFormat
{
    /// <summary>Electronic copy: entries with seals, checkpoints and a manifest; verifiable offline.</summary>
    JsonLines = 1,

    /// <summary>Human-readable rendering in the presentation time zone, UTC kept in its own column.</summary>
    Csv = 2,
}

/// <summary>One chain and a sequence or time range (time wins when both are set).</summary>
public sealed record AuditExportRequest(
    string ChainId,
    AuditExportFormat Format
)
{
    public long? FromSequence { get; init; }

    public long? ToSequence { get; init; }

    /// <summary>Inclusive.</summary>
    public DateTimeOffset? FromUtc { get; init; }

    /// <summary>Exclusive.</summary>
    public DateTimeOffset? ToUtc { get; init; }

    /// <summary>Decrypts protected fields into a separate member; the hashed payload stays intact.</summary>
    public bool IncludeProtectedValues { get; init; }

    /// <summary>Who exported, stated in the manifest and the inspection event.</summary>
    public string? ExporterSubject { get; init; }

    /// <summary>Impersonation: the subject whose session the exporter used.</summary>
    public string? ExporterOnBehalfOf { get; init; }

    /// <summary>
    /// The index of the database that holds an unprefixed legacy Records
    /// chain in a host with a database per tenant; refused with
    /// Audit.InvalidPartition for an Access chain or a prefixed partition.
    /// </summary>
    public short? Database { get; init; }

    public static AuditExportRequest For(
        AuditStream stream,
        string partition,
        AuditExportFormat format
    ) => new(AuditChains.ChainId(stream, partition), format);

    public override string ToString() => "[audit export request]";
}

public sealed record AuditExportResult(
    string ChainId,
    long FromSequence,
    long ToSequence,
    long Entries
);

public interface IAuditExporter
{
    /// <summary>Streams the range with constant memory; records Audit.Exported first.</summary>
    Task<AuditExportResult> ExportAsync(
        Stream output,
        AuditExportRequest request,
        CancellationToken cancellationToken
    );
}

/// <summary>
/// Exports any registered IAuditChainSource; with chains, the source comes
/// from IAuditChainSources and sources is not read.
/// </summary>
public sealed partial class AuditExporter(
    IEnumerable<IAuditChainSource> sources,
    IEnumerable<IAuditInspectionRecorder> recorders,
    TimeProvider clock,
    IAuditCheckpointSigner? signer = null,
    AuditVerificationKeys? keys = null,
    ISecretProtector? protector = null,
    IZonedClock? zone = null,
    IAuditChainSources? chains = null
) : IAuditExporter
{
    private static readonly string TasselliVersion = typeof(AuditExporter)
        .Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()
        ?.InformationalVersion
        ?? "unknown";

    private static readonly byte[] NewLine = [(byte)'\n'];

    private readonly IAuditChainSources _chains = chains
        ?? new AuditChainSources(sources);
    private readonly IAuditInspectionRecorder[] _recorders = [.. recorders];

    public async Task<AuditExportResult> ExportAsync(
        Stream output,
        AuditExportRequest request,
        CancellationToken cancellationToken
    )
    {
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(request);
        if (
            !AuditChains.TryParse(
                request.ChainId,
                out AuditStream stream,
                out string partition
            )
        )
        {
            throw new AuditException(AuditErrorCodes.InvalidPartition);
        }
        IAuditChainSource source = (
            request.Database is { } database
                ? await _chains.ForDatabaseAsync(
                    request.ChainId,
                    database,
                    cancellationToken
                )
                : await _chains.ForChainAsync(
                    request.ChainId,
                    cancellationToken
                )
        )
            ?? throw new InvalidOperationException(
                "No audit chain source holds the chain."
            );
        if (request.IncludeProtectedValues && stream == AuditStream.Access)
        {
            // Access events hold no protected values; client data is never
            // part of the chain or its export.
            throw new AuditException(AuditErrorCodes.InvalidValue);
        }
        if (request.IncludeProtectedValues && protector is null)
        {
            throw new InvalidOperationException(
                "Protected values need an ISecretProtector."
            );
        }
        AuditChainHead? head = await source.ReadHeadAsync(
            request.ChainId,
            cancellationToken
        );
        // A retired chain starts after its origin; the bundle carries the
        // retirement and the checkpoint at its sequence.
        AuditRetirement? origin = await source.ReadOriginAsync(
            request.ChainId,
            cancellationToken
        );
        // The bundle carries the retirement, so its reader sees one that does
        // not hold; the rendering could only leave its entries out in silence.
        if (
            origin is not null
            && request.Format == AuditExportFormat.Csv
            && !AuditRetirements.SignatureValid(
                origin,
                keys?.RetentionKeys ?? []
            )
        )
        {
            origin = null;
        }
        (long from, long to) = await RangeAsync(
            source,
            request,
            head,
            cancellationToken
        );
        if (origin is not null)
        {
            from = Math.Max(from, origin.ThroughSequence + 1);
            // A range that starts later is a partial export like any other:
            // the checkpoint before it is its start.
            if (from != origin.ThroughSequence + 1)
            {
                origin = null;
            }
        }
        var inspection = new AuditInspection(
            AuditInspection.Exported,
            request.ChainId,
            from,
            to
        )
        {
            Format = request.Format.ToString(),
            IncludesProtectedValues = request.IncludeProtectedValues,
            SubjectKey = request.ExporterSubject,
            OnBehalfOfKey = request.ExporterOnBehalfOf,
            Database = request.Database,
        };
        foreach (IAuditInspectionRecorder recorder in _recorders)
        {
            await recorder.RecordAsync(inspection, cancellationToken);
        }
        long entries =
            request.Format == AuditExportFormat.Csv
                ? await CsvAsync(
                    output,
                    source,
                    request,
                    stream,
                    partition,
                    from,
                    to,
                    cancellationToken
                )
                : await LinesAsync(
                    output,
                    source,
                    request,
                    stream,
                    partition,
                    head,
                    origin,
                    from,
                    to,
                    cancellationToken
                );
        return new AuditExportResult(request.ChainId, from, to, entries);
    }

    private static async Task<(long From, long To)> RangeAsync(
        IAuditChainSource source,
        AuditExportRequest request,
        AuditChainHead? head,
        CancellationToken cancellationToken
    )
    {
        long last = head?.Sequence ?? 0;
        if (request.FromUtc is not null || request.ToUtc is not null)
        {
            (long From, long To)? found = await source.FindSequenceRangeAsync(
                request.ChainId,
                request.FromUtc?.UtcTicks ?? 0,
                request.ToUtc?.UtcTicks ?? long.MaxValue,
                cancellationToken
            );
            return found ?? (1, 0);
        }
        long from = Math.Max(1, request.FromSequence ?? 1);
        long to = Math.Min(last, request.ToSequence ?? last);
        return (from, to);
    }

    private async Task<long> LinesAsync(
        Stream output,
        IAuditChainSource source,
        AuditExportRequest request,
        AuditStream stream,
        string partition,
        AuditChainHead? head,
        AuditRetirement? origin,
        long from,
        long to,
        CancellationToken cancellationToken
    )
    {
        await using var writer = new Utf8JsonWriter(output);
        long count = 0;
        string? lastHash = null;
        if (to >= from)
        {
            await foreach (
                AuditChainItem item in source.ReadSealedAsync(
                    request.ChainId,
                    from,
                    to,
                    cancellationToken
                )
            )
            {
                if (item.Content is { } content)
                {
                    JsonElement? revealed =
                        request.IncludeProtectedValues
                        && stream == AuditStream.Records
                            ? AuditPayload.Reveal(
                                content.GetProperty("payload").GetString()!,
                                protector!,
                                partition,
                                content.GetProperty("entityType").GetString()!
                            )
                            : null;
                    AuditBundleFormat.WriteEntry(writer, content, revealed);
                    await LineAsync(writer, output, cancellationToken);
                }
                AuditBundleFormat.WriteSeal(writer, item.Seal);
                await LineAsync(writer, output, cancellationToken);
                lastHash = item.Seal.ChainHash;
                count++;
            }
        }
        int checkpoints = 0;
        await foreach (
            AuditCheckpoint checkpoint in source.ReadCheckpointsAsync(
                request.ChainId,
                cancellationToken
            )
        )
        {
            if (
                checkpoint.Sequence >= from - 1 && checkpoint.Sequence <= to
                || origin is not null
                    && checkpoint.Sequence == origin.ThroughSequence
            )
            {
                AuditBundleFormat.WriteCheckpoint(writer, checkpoint);
                await LineAsync(writer, output, cancellationToken);
                checkpoints++;
            }
        }
        writer.WriteStartObject();
        writer.WriteString("type", "manifest");
        writer.WriteNumber("formatVersion", AuditBundleFormat.FormatVersion);
        writer.WriteString("tasselliVersion", TasselliVersion);
        writer.WriteString("chainId", request.ChainId);
        if (request.Database is { } database)
        {
            // A label: a legacy chain id names no database. Not signed.
            writer.WriteNumber("database", database);
        }
        writer.WriteString("stream", AuditChains.Name(stream));
        writer.WriteNumber("fromSequence", from);
        writer.WriteNumber("toSequence", to);
        writer.WriteNumber("entries", count);
        writer.WriteString("lastChainHash", lastHash);
        writer.WriteNumber("headSequence", head?.Sequence ?? 0);
        writer.WriteString("headChainHash", head?.ChainHash);
        writer.WriteNumber("checkpoints", checkpoints);
        if (origin is not null)
        {
            writer.WritePropertyName("origin");
            AuditBundleFormat.WriteRetirement(writer, origin);
        }
        writer.WriteStartArray("publicKeys");
        foreach (AuditPublicKey key in keys?.Keys ?? signer?.PublicKeys ?? [])
        {
            writer.WriteStartObject();
            writer.WriteString("keyId", key.KeyId);
            writer.WriteString("algorithm", key.Algorithm);
            writer.WriteString("publicKey", key.PublicKey);
            WriteInstant(writer, "validFrom", key.ValidFrom);
            WriteInstant(writer, "validUntil", key.ValidUntil);
            writer.WriteEndObject();
        }
        writer.WriteEndArray();
        WriteInstant(writer, "exportedUtc", clock.GetUtcNow());
        writer.WriteString("exporterSubject", request.ExporterSubject);
        writer.WriteString("exporterOnBehalfOf", request.ExporterOnBehalfOf);
        writer.WriteBoolean(
            "includesProtectedValues",
            request.IncludeProtectedValues
        );
        writer.WriteEndObject();
        await LineAsync(writer, output, cancellationToken);
        return count;
    }

    private async Task<long> CsvAsync(
        Stream output,
        IAuditChainSource source,
        AuditExportRequest request,
        AuditStream stream,
        string partition,
        long from,
        long to,
        CancellationToken cancellationToken
    )
    {
        if (stream == AuditStream.Access)
        {
            return await AccessCsvAsync(
                output,
                source,
                request,
                from,
                to,
                cancellationToken
            );
        }
        TimeZoneInfo timeZone = zone?.TimeZone ?? TimeZoneInfo.Utc;
        await using var text = new StreamWriter(
            output,
            new UTF8Encoding(false),
            64 * 1024,
            leaveOpen: true
        )
        {
            NewLine = "\r\n",
        };
        await text.WriteLineAsync(
            "sequence,status,entry_id,recorded_utc,recorded_local,time_zone,action,entity_type,entity_key,performed_by,actor_kind,on_behalf_of,session_id,display_name,reason_code,reason_text,authority,correlation_id,transaction_id,target_entry_id,payload,protected_values,content_hash,chain_hash"
        );
        long count = 0;
        if (to < from)
        {
            return 0;
        }
        await foreach (
            AuditChainItem item in source.ReadSealedAsync(
                request.ChainId,
                from,
                to,
                cancellationToken
            )
        )
        {
            count++;
            JsonElement? content = item.Content;
            string Field(string name) =>
                content is { } present
                && present.TryGetProperty(name, out JsonElement value)
                    ? value.ValueKind switch
                    {
                        JsonValueKind.Null => "",
                        JsonValueKind.String => value.GetString()!,
                        _ => value.GetRawText(),
                    }
                    : "";
            string utc = "";
            string local = "";
            if (item.RecordedUtcTicks is { } ticks)
            {
                var instant = new DateTimeOffset(ticks, TimeSpan.Zero);
                utc = instant.ToString("O", CultureInfo.InvariantCulture);
                local = TimeZoneInfo
                    .ConvertTime(instant, timeZone)
                    .ToString(
                        "yyyy-MM-dd HH:mm:ss zzz",
                        CultureInfo.InvariantCulture
                    );
            }
            string revealed =
                request.IncludeProtectedValues && content is { } entry
                    ? AuditPayload
                        .Reveal(
                            Field("payload"),
                            protector!,
                            partition,
                            entry.GetProperty("entityType").GetString()!
                        )
                        .GetRawText()
                    : "";
            string[] cells =
            [
                item.Seal.Sequence.ToString(CultureInfo.InvariantCulture),
                content is null ? "MissingEntry" : item.Seal.Status.ToString(),
                item.Seal.EntryId.ToString("D"),
                utc,
                local,
                timeZone.Id,
                Field("action") is { Length: > 0 } action
                    ? (
                        (AuditAction)
                            int.Parse(action, CultureInfo.InvariantCulture)
                    ).ToString()
                    : "",
                Field("entityType"),
                Field("entityKey"),
                Field("performedByKey"),
                Field("actorKind") is { Length: > 0 } kind
                    ? (
                        (AuditActorKind)
                            int.Parse(kind, CultureInfo.InvariantCulture)
                    ).ToString()
                    : "",
                Field("onBehalfOfKey"),
                Field("sessionId"),
                Field("displayName"),
                Field("reasonCode"),
                Field("reasonText"),
                Field("authority"),
                Field("correlationId"),
                Field("transactionId"),
                Field("targetEntryId"),
                Field("payload"),
                revealed,
                item.Seal.ContentHash,
                item.Seal.ChainHash,
            ];
            await text.WriteLineAsync(string.Join(',', cells.Select(Cell)));
        }
        return count;
    }

    private async Task<long> AccessCsvAsync(
        Stream output,
        IAuditChainSource source,
        AuditExportRequest request,
        long from,
        long to,
        CancellationToken cancellationToken
    )
    {
        TimeZoneInfo timeZone = zone?.TimeZone ?? TimeZoneInfo.Utc;
        await using var text = new StreamWriter(
            output,
            new UTF8Encoding(false),
            64 * 1024,
            leaveOpen: true
        )
        {
            NewLine = "\r\n",
        };
        await text.WriteLineAsync(
            "sequence,status,event_id,occurred_utc,occurred_local,time_zone,event_code,account_key,actor_key,session_id,authority_hash,commitment,content_hash,chain_hash"
        );
        long count = 0;
        if (to < from)
        {
            return 0;
        }
        await foreach (
            AuditChainItem item in source.ReadSealedAsync(
                request.ChainId,
                from,
                to,
                cancellationToken
            )
        )
        {
            count++;
            JsonElement? content = item.Content;
            string Field(string name) =>
                content is { } present
                && present.TryGetProperty(name, out JsonElement value)
                    ? value.ValueKind switch
                    {
                        JsonValueKind.Null => "",
                        JsonValueKind.String => value.GetString()!,
                        _ => value.GetRawText(),
                    }
                    : "";
            string utc = "";
            string local = "";
            if (item.RecordedUtcTicks is { } ticks)
            {
                var instant = new DateTimeOffset(ticks, TimeSpan.Zero);
                utc = instant.ToString("O", CultureInfo.InvariantCulture);
                local = TimeZoneInfo
                    .ConvertTime(instant, timeZone)
                    .ToString(
                        "yyyy-MM-dd HH:mm:ss zzz",
                        CultureInfo.InvariantCulture
                    );
            }
            string[] cells =
            [
                item.Seal.Sequence.ToString(CultureInfo.InvariantCulture),
                content is null ? "MissingEntry" : item.Seal.Status.ToString(),
                item.Seal.EntryId.ToString("D"),
                utc,
                local,
                timeZone.Id,
                Field("eventCode"),
                Field("accountKey"),
                Field("actorKey"),
                Field("sessionId"),
                Field("authorityHash"),
                Field("commitment"),
                item.Seal.ContentHash,
                item.Seal.ChainHash,
            ];
            await text.WriteLineAsync(string.Join(',', cells.Select(Cell)));
        }
        return count;
    }

    // RFC 4180 quoting; an apostrophe goes before a formula character at the
    // start of a cell because the rendering is meant for spreadsheets, and one
    // that splits the line at ';', a tab or a line end starts a cell there.
    // The JSON Lines bundle is the exact copy.
    private static string Cell(string value)
    {
        value = FormulaStart().Replace(value, "$1'");
        return value.IndexOfAny([',', ';', '"', '\t', '\r', '\n']) >= 0
            ? "\""
                + value.Replace("\"", "\"\"", StringComparison.Ordinal)
                + "\""
            : value;
    }

    [GeneratedRegex(
        "((?:\\A|[;\\t\\r\\n])[ \"]*)(?=[=+@\\-]|(?<=\\A)[\\t\\r])"
    )]
    private static partial Regex FormulaStart();

    private static void WriteInstant(
        Utf8JsonWriter writer,
        string name,
        DateTimeOffset? value
    )
    {
        if (value is { } present)
        {
            writer.WriteString(
                name,
                present
                    .ToUniversalTime()
                    .ToString("O", CultureInfo.InvariantCulture)
            );
        }
        else
        {
            writer.WriteNull(name);
        }
    }

    private static async Task LineAsync(
        Utf8JsonWriter writer,
        Stream output,
        CancellationToken cancellationToken
    )
    {
        await writer.FlushAsync(cancellationToken);
        await output.WriteAsync(NewLine, cancellationToken);
        writer.Reset(output);
    }
}
