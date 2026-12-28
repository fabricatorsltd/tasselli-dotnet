using System.Buffers;
using System.Collections.Immutable;
using System.Globalization;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.Secrets;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Auditing.AspNetCore;

/// <summary>Permission names and rate limiting policies the host defines; none has a default.</summary>
public sealed class AuditEntryRouteOptions
{
    /// <summary>The upper bound of RevealMaximumAge.</summary>
    public static readonly TimeSpan MaximumRevealAge = TimeSpan.FromMinutes(15);

    public string Prefix { get; set; } = "/audit";

    /// <summary>Required for every route; the permission binder sees the partition in the query.</summary>
    public string ReadPermission { get; set; } = "";

    /// <summary>Required in addition to ReadPermission for the reveal routes.</summary>
    public string RevealPermission { get; set; } = "";

    /// <summary>Required: the rate limiting policy of list and get.</summary>
    public string ReadRateLimitPolicy { get; set; } = "";

    /// <summary>Required: the rate limiting policy of the reveal routes, apart from reads.</summary>
    public string RevealRateLimitPolicy { get; set; } = "";

    /// <summary>
    /// Required: applies the fresh step-up of the reveal routes, for example
    /// routes => routes.RequireTasselliAssurance(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5), allowElevation: true).
    /// Every assurance requirement it declares on a reveal endpoint must be at
    /// least MultiFactor within RevealMaximumAge, checked at mapping, and each
    /// request checks that the assurance wrapper enforced such a requirement
    /// (IAssuranceVerifiedFeature).
    /// </summary>
    public Action<IEndpointConventionBuilder>? RequireStepUp { get; set; }

    /// <summary>The oldest step-up a reveal accepts: 5 minutes by default, at most 15.</summary>
    public TimeSpan RevealMaximumAge { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Writes Audit.Viewed for every list and get; off by default.</summary>
    public bool RecordViews { get; set; }
}

public static class AuditEntryEndpoints
{
    private const string NotFoundCode = "Audit.NotFound";
    private const string UnavailableCode = "Audit.RecordUnavailable";

    // An impersonation session carries the staff account key in this claim
    // (InteractiveSessionDefaults.ActorKeyClaim).
    private const string ImpersonationClaim = "tasselli:actor_key";
    private const string RevealAction = "tasselli.audit-reveal";

    /// <summary>
    /// Maps GET {prefix}/records/entries, GET {prefix}/records/entries/{id},
    /// GET {prefix}/records/entries/reveal and GET
    /// {prefix}/records/entries/{id}/reveal, each with ?partition=. Reads
    /// need ReadPermission, an IAuditReadAccess that resolves a reader for
    /// the partition (null answers 404) and ReadRateLimitPolicy; reveals add
    /// RevealPermission, the reader's MayReveal, the step-up of
    /// RequireStepUp, RevealRateLimitPolicy and at most 20 entries a page,
    /// and record Audit.Revealed before any value is written; a failed
    /// record answers 503. Throws InvalidOperationException when an option,
    /// AddTasselliAuditEntryReader, IAuditReadAccess, an
    /// IAuditInspectionRecorder or an ISecretProtector is missing, or when
    /// the step-up is below MultiFactor or older than RevealMaximumAge.
    /// </summary>
    public static RouteGroupBuilder MapTasselliAuditEntries(
        this IEndpointRouteBuilder endpoints,
        Action<AuditEntryRouteOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new AuditEntryRouteOptions();
        configure(options);
        if (
            new[]
            {
                options.ReadPermission,
                options.RevealPermission,
                options.ReadRateLimitPolicy,
                options.RevealRateLimitPolicy,
            }.Any(string.IsNullOrWhiteSpace)
        )
        {
            throw new InvalidOperationException(
                "MapTasselliAuditEntries needs read and reveal permissions and rate limiting policies."
            );
        }
        if (options.RequireStepUp is null)
        {
            throw new InvalidOperationException(
                "MapTasselliAuditEntries needs RequireStepUp (for example RequireTasselliAssurance)."
            );
        }
        if (
            options.RevealMaximumAge <= TimeSpan.Zero
            || options.RevealMaximumAge
                > AuditEntryRouteOptions.MaximumRevealAge
        )
        {
            throw new InvalidOperationException(
                "RevealMaximumAge must be above zero and at most 15 minutes."
            );
        }
        IServiceProviderIsService registered =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        foreach (
            (Type service, string missing) in new[]
            {
                (typeof(IAuditEntryReader), "AddTasselliAuditEntryReader"),
                (typeof(IAuditReadAccess), "an IAuditReadAccess"),
                (
                    typeof(IAuditInspectionRecorder),
                    "an IAuditInspectionRecorder (AddTasselliAuditInspectionRecorder or AddTasselliAccessChain)"
                ),
                (typeof(ISecretProtector), "an ISecretProtector"),
            }
        )
        {
            if (!registered.IsService(service))
            {
                throw new InvalidOperationException(
                    "MapTasselliAuditEntries requires " + missing + "."
                );
            }
        }
        // Conventions on a group run only when its endpoints are built, so
        // the floor is first checked on a probe endpoint.
        var probe = new ConventionProbe();
        options.RequireStepUp(probe);
        if (!MeetsFloor(probe.Build(), options.RevealMaximumAge))
        {
            throw new InvalidOperationException(
                "The reveal step-up must require at least MultiFactor within RevealMaximumAge."
            );
        }

        RouteGroupBuilder group = endpoints.MapGroup(options.Prefix);
        RouteGroupBuilder reads = group.MapGroup("/records/entries");
        reads.RequireTasselliPermission(options.ReadPermission);
        reads.RequireDeclaredRateLimit(options.ReadRateLimitPolicy);
        reads.MapGet("", (HttpContext http, string partition) =>
            ListAsync(http, options, partition, reveal: false)
        );
        reads.MapGet(
            "/{id:guid}",
            (HttpContext http, Guid id, string partition) =>
                GetAsync(http, options, partition, id, reveal: false)
        );

        RouteGroupBuilder reveals = group.MapGroup("/records/entries");
        reveals.RequireTasselliPermission(options.ReadPermission);
        reveals.RequireTasselliPermission(options.RevealPermission);
        reveals.RequireDeclaredRateLimit(options.RevealRateLimitPolicy);
        options.RequireStepUp(reveals);
        // Per request, on what the assurance wrapper enforced rather than on
        // what the endpoint declares: a convention added after mapping, or a
        // requirement type nothing enforces, cannot lower the floor.
        reveals.AddEndpointFilter(
            (context, next) =>
                context.HttpContext.Features.Get<IAssuranceVerifiedFeature>()
                    is { } verified
                && MeetsFloor([verified.Requirement], options.RevealMaximumAge)
                    ? next(context)
                    : throw new InvalidOperationException(
                        "The reveal routes require an enforced MultiFactor step-up within RevealMaximumAge."
                    )
        );
        reveals.MapGet("/reveal", (HttpContext http, string partition) =>
            ListAsync(http, options, partition, reveal: true)
        );
        reveals.MapGet(
            "/{id:guid}/reveal",
            (HttpContext http, Guid id, string partition) =>
                GetAsync(http, options, partition, id, reveal: true)
        );
        return group;
    }

    internal static bool MeetsFloor(
        AssuranceRequirement[] requirements,
        TimeSpan maximumAge
    ) =>
        requirements.Length > 0
        && requirements.All(requirement =>
            Rank(requirement.Level) >= Rank(AuthenticationAssurance.MultiFactor)
            && requirement.MaximumAge <= maximumAge
        );

    internal static async Task<bool> ImpersonatingAsync(HttpContext http) =>
        http.User.HasClaim(claim => claim.Type == ImpersonationClaim)
        || http.RequestServices.GetService<IAuditActorSource>() is { } source
            && await source.GetCurrentAsync(http.RequestAborted)
                is { OnBehalfOfKey: not null };

    private static async Task<IResult> ListAsync(
        HttpContext http,
        AuditEntryRouteOptions options,
        string partition,
        bool reveal
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        if (
            Query(http, partition, reveal) is not { } query
            || !query.IsValid()
            || reveal && query.Limit > AuditEntryQuery.MaximumRevealLimit
        )
        {
            return Invalid();
        }
        if (await RefusedAsync(http, partition, reveal) is { } refused)
        {
            return refused;
        }
        AuditEntryPage? page;
        try
        {
            page = await http
                .RequestServices.GetRequiredService<IAuditEntryReader>()
                .ListAsync(query, http.RequestAborted);
        }
        catch (AuditException error)
            when (error.Code == AuditErrorCodes.InvalidValue)
        {
            return Invalid();
        }
        if (page is null)
        {
            return NotFound();
        }
        return await RespondAsync(
            http,
            options,
            query,
            partition,
            page.Items,
            page.NextCursor,
            reveal
        );
    }

    private static async Task<IResult> GetAsync(
        HttpContext http,
        AuditEntryRouteOptions options,
        string partition,
        Guid id,
        bool reveal
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        if (!AuditChains.IsValidPartition(partition))
        {
            return Invalid();
        }
        if (await RefusedAsync(http, partition, reveal) is { } refused)
        {
            return refused;
        }
        AuditEntryView? entry = await http
            .RequestServices.GetRequiredService<IAuditEntryReader>()
            .GetAsync(partition, id, http.RequestAborted);
        if (entry is null)
        {
            return NotFound();
        }
        // The id is part of what was read: record it as the query's cursor.
        var query = new AuditEntryQuery(partition)
        {
            Limit = 1,
            Cursor = id.ToString("D", CultureInfo.InvariantCulture),
        };
        return await RespondAsync(
            http,
            options,
            query,
            partition,
            [entry],
            null,
            reveal,
            single: true
        );
    }

    // Impersonation first, then the access port: null answers 404 whatever
    // the reveal right, so a partition the caller may not read stays unknown.
    private static async Task<IResult?> RefusedAsync(
        HttpContext http,
        string partition,
        bool reveal
    )
    {
        if (reveal && await ImpersonatingAsync(http))
        {
            return Result
                .Failure(new ImpersonationRefusedError(RevealAction, null))
                .ToApiResult();
        }
        AuditReader? reader = await http
            .RequestServices.GetRequiredService<IAuditReadAccess>()
            .ResolveReaderAsync(http.User, partition, http.RequestAborted);
        http.Items[typeof(AuditReader)] = reader;
        if (reader is null)
        {
            return NotFound();
        }
        return reveal && !reader.MayReveal
            ? Result
                .Failure(
                    Error.Forbidden(
                        "Audit.RevealDenied",
                        "Revealing protected values is not allowed."
                    )
                )
                .ToApiResult()
            : null;
    }

    private static async Task<IResult> RespondAsync(
        HttpContext http,
        AuditEntryRouteOptions options,
        AuditEntryQuery query,
        string partition,
        IReadOnlyList<AuditEntryView> items,
        string? nextCursor,
        bool reveal,
        bool single = false
    )
    {
        if (reveal || options.RecordViews)
        {
            long[] sealedSequences =
            [
                .. items.Select(item => item.Sequence).OfType<long>(),
            ];
            (string? subject, string? onBehalfOf) = await InspectorAsync(http);
            var inspection = new AuditInspection(
                reveal ? AuditInspection.Revealed : AuditInspection.Viewed,
                AuditChains.ChainId(AuditStream.Records, partition),
                sealedSequences.Length == 0 ? 0 : sealedSequences.Min(),
                sealedSequences.Length == 0 ? 0 : sealedSequences.Max()
            )
            {
                Format = (reveal ? "reveal:" : "view:") + query.Hash(),
                IncludesProtectedValues = reveal,
                SubjectKey = subject,
                OnBehalfOfKey = onBehalfOf,
            };
            try
            {
                foreach (
                    IAuditInspectionRecorder recorder in http.RequestServices.GetServices<IAuditInspectionRecorder>()
                )
                {
                    await recorder.RecordAsync(inspection, http.RequestAborted);
                }
            }
            catch (Exception error)
                when (error is not OperationCanceledException)
            {
                // Nothing is shown that was not recorded.
                return Results.Json(
                    new ResultEnvelope<object>(
                        false,
                        null,
                        Error.Problem(
                            UnavailableCode,
                            "The read could not be recorded; nothing was shown."
                        )
                    )
                    {
                        TraceId = TasselliTraceId.Get(http),
                    },
                    statusCode: StatusCodes.Status503ServiceUnavailable
                );
            }
        }
        ISecretProtector? protector = reveal
            ? http.RequestServices.GetRequiredService<ISecretProtector>()
            : null;
        var buffer = new ArrayBufferWriter<byte>(1024);
        using (var writer = new Utf8JsonWriter(buffer))
        {
            if (single)
            {
                WriteEntry(writer, items[0], partition, protector);
            }
            else
            {
                writer.WriteStartObject();
                writer.WriteStartArray("items");
                foreach (AuditEntryView item in items)
                {
                    WriteEntry(writer, item, partition, protector);
                }
                writer.WriteEndArray();
                writer.WriteString("nextCursor", nextCursor);
                writer.WriteEndObject();
            }
        }
        return Results.Bytes(
            buffer.WrittenMemory.ToArray(),
            "application/json"
        );
    }

    private static void WriteEntry(
        Utf8JsonWriter writer,
        AuditEntryView entry,
        string partition,
        ISecretProtector? protector
    )
    {
        writer.WriteStartObject();
        writer.WriteString("id", entry.Id);
        writer.WriteString(
            "recordedUtc",
            entry.RecordedUtc.UtcDateTime.ToString(
                "O",
                CultureInfo.InvariantCulture
            )
        );
        writer.WriteString("action", entry.Action.ToString());
        writer.WriteString("entityType", entry.EntityType);
        writer.WriteString("entityKey", entry.EntityKey);
        writer.WriteStartObject("actor");
        writer.WriteString("key", entry.Actor.SubjectKey);
        writer.WriteString("kind", entry.Actor.Kind.ToString());
        writer.WriteString("onBehalfOfKey", entry.Actor.OnBehalfOfKey);
        writer.WriteString("displayName", entry.Actor.DisplayName);
        writer.WriteEndObject();
        if (entry.Reason is { } reason)
        {
            writer.WriteStartObject("reason");
            writer.WriteString("code", reason.Code);
            writer.WriteString("text", reason.Text);
            writer.WriteEndObject();
        }
        else
        {
            writer.WriteNull("reason");
        }
        writer.WriteString("authority", entry.Authority);
        writer.WriteString("correlationId", entry.CorrelationId);
        if (entry.TargetEntryId is { } target)
        {
            writer.WriteString("targetEntryId", target);
        }
        else
        {
            writer.WriteNull("targetEntryId");
        }
        writer.WriteBoolean("sealed", entry.Sealed);
        if (entry.Sequence is { } sequence)
        {
            writer.WriteNumber("sequence", sequence);
        }
        else
        {
            writer.WriteNull("sequence");
        }
        ImmutableArray<AuditPayloadField> fields;
        try
        {
            fields = AuditPayload.Read(entry.Payload, entry.PayloadVersion);
        }
        catch (AuditException)
        {
            // One unreadable stored payload does not hide the page.
            writer.WriteString("fieldsError", "invalid");
            writer.WriteEndObject();
            return;
        }
        Dictionary<int, (JsonElement? Old, JsonElement? New)?> revealed =
            protector is null ? [] : Reveal(entry, partition, protector);
        writer.WriteStartArray("fields");
        for (int position = 0; position < fields.Length; position++)
        {
            WriteField(writer, fields[position], position, revealed);
        }
        writer.WriteEndArray();
        writer.WriteEndObject();
    }

    private static void WriteField(
        Utf8JsonWriter writer,
        AuditPayloadField field,
        int position,
        Dictionary<int, (JsonElement? Old, JsonElement? New)?> revealed
    )
    {
        writer.WriteStartObject();
        writer.WriteString("key", field.Name);
        writer.WriteString(
            "capture",
            field.Capture switch
            {
                AuditFieldCapture.Protected => "protected",
                AuditFieldCapture.Excluded => "excluded",
                _ => "plain",
            }
        );
        if (field.StoreGenerated)
        {
            writer.WriteBoolean("storeGenerated", true);
        }
        WriteValue(writer, "old", field.Old);
        WriteValue(writer, "new", field.New);
        if (field.Format is { } format)
        {
            writer.WriteString("format", FormatName(format));
        }
        if (field.ReferenceType is { } reference)
        {
            writer.WriteString("ref", reference);
        }
        if (field.OldLabel is { } oldLabel)
        {
            writer.WriteString("oldLabel", oldLabel);
        }
        if (field.NewLabel is { } newLabel)
        {
            writer.WriteString("newLabel", newLabel);
        }
        if (
            field.Capture == AuditFieldCapture.Protected
            && revealed.TryGetValue(
                position,
                out (JsonElement? Old, JsonElement? New)? values
            )
        )
        {
            if (values is { } plain)
            {
                writer.WriteStartObject("revealed");
                WriteValue(writer, "old", plain.Old);
                WriteValue(writer, "new", plain.New);
                writer.WriteEndObject();
            }
            else
            {
                writer.WriteString("revealError", "unavailable");
            }
        }
        writer.WriteEndObject();
    }

    private static void WriteValue(
        Utf8JsonWriter writer,
        string name,
        JsonElement? value
    )
    {
        if (value is { } present)
        {
            writer.WritePropertyName(name);
            present.WriteTo(writer);
        }
    }

    // Per field, so one value that cannot be decrypted (rotated key,
    // tampered text) leaves the others readable; null marks the failure. By
    // position, because an owned object replaced whole stores two fields of
    // one name: the old value and the new one.
    private static Dictionary<
        int,
        (JsonElement? Old, JsonElement? New)?
    > Reveal(AuditEntryView entry, string partition, ISecretProtector protector)
    {
        var revealed = new Dictionary<int, (JsonElement?, JsonElement?)?>();
        using var document = JsonDocument.Parse(entry.Payload);
        int position = -1;
        foreach (JsonElement field in document.RootElement.EnumerateArray())
        {
            position++;
            if (
                !field.TryGetProperty("capture", out JsonElement capture)
                || capture.GetString() != "protected"
            )
            {
                continue;
            }
            string name = field.GetProperty("name").GetString()!;
            SecretProtectionScope scope = AuditPayload.FieldScope(
                partition,
                entry.EntityType,
                name
            );
            try
            {
                revealed[position] = (
                    Decrypt(field, "old", protector, scope),
                    Decrypt(field, "new", protector, scope)
                );
            }
            // Wrong key, tampered or truncated text, or plaintext that is
            // not JSON.
            catch (Exception error)
                when (error
                        is CryptographicException
                            or JsonException
                            or FormatException
                            or ArgumentException
                )
            {
                revealed[position] = null;
            }
        }
        return revealed;
    }

    private static JsonElement? Decrypt(
        JsonElement field,
        string side,
        ISecretProtector protector,
        SecretProtectionScope scope
    )
    {
        if (!field.TryGetProperty(side, out JsonElement value))
        {
            return null;
        }
        if (value.ValueKind == JsonValueKind.Null)
        {
            return value.Clone();
        }
        using var plain = JsonDocument.Parse(
            protector.Unprotect(scope, value.GetString()!)
        );
        return plain.RootElement.Clone();
    }

    private static AuditEntryQuery? Query(
        HttpContext http,
        string partition,
        bool reveal
    )
    {
        IQueryCollection values = http.Request.Query;
        if (values.Any(pair => pair.Value.Count > 1))
        {
            return null;
        }
        string? Single(string name) =>
            values.TryGetValue(name, out StringValues value) ? value[0] : null;
        AuditAction? action = null;
        if (Single("action") is { } actionText)
        {
            if (
                !Enum.TryParse(actionText, true, out AuditAction parsed)
                || !actionText.All(char.IsAsciiLetter)
            )
            {
                return null;
            }
            action = parsed;
        }
        AuditEntryOrder order;
        switch (Single("order"))
        {
            case null or "recorded":
                order = AuditEntryOrder.Recorded;
                break;
            case "sequence":
                order = AuditEntryOrder.Sequence;
                break;
            default:
                return null;
        }
        int limit = reveal
            ? AuditEntryQuery.MaximumRevealLimit
            : AuditEntryQuery.DefaultLimit;
        if (Single("limit") is { } limitText)
        {
            if (
                !int.TryParse(
                    limitText,
                    NumberStyles.None,
                    CultureInfo.InvariantCulture,
                    out limit
                )
            )
            {
                return null;
            }
        }
        if (
            !Instant(Single("fromUtc"), out DateTimeOffset? from)
            || !Instant(Single("toUtc"), out DateTimeOffset? to)
        )
        {
            return null;
        }
        return new AuditEntryQuery(partition)
        {
            EntityType = Single("entityType"),
            EntityKey = Single("entityKey"),
            Action = action,
            ReasonCode = Single("reasonCode"),
            FromUtc = from,
            ToUtc = to,
            Order = order,
            Limit = limit,
            Cursor = Single("cursor"),
        };
    }

    private static bool Instant(string? text, out DateTimeOffset? value)
    {
        value = null;
        if (text is null)
        {
            return true;
        }
        if (
            !DateTimeOffset.TryParse(
                text,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal,
                out DateTimeOffset parsed
            )
        )
        {
            return false;
        }
        value = parsed;
        return true;
    }

    // Every requirement on the endpoint meets the floor, not only the fold:
    // only the Tasselli assurance metadata is enforced, so a weaker entry is
    // never hidden behind a stricter one of another type.
    private static bool MeetsFloor(
        IEnumerable<object> metadata,
        TimeSpan maximumAge
    ) =>
        MeetsFloor(
            [
                .. metadata
                    .OfType<IAssuranceRequirementMetadata>()
                    .Select(item => item.Requirement)
                    .OfType<AssuranceRequirement>(),
            ],
            maximumAge
        );

    // The payload's frozen wire names (AuditPayload); never the member names.
    private static string FormatName(AuditValueFormat format) =>
        format switch
        {
            AuditValueFormat.Text => "text",
            AuditValueFormat.Number => "number",
            AuditValueFormat.Decimal => "decimal",
            AuditValueFormat.Boolean => "boolean",
            AuditValueFormat.Date => "date",
            AuditValueFormat.DateTime => "datetime",
            AuditValueFormat.Enum => "enum",
            AuditValueFormat.Reference => "reference",
            _ => throw new AuditException(AuditErrorCodes.InvalidValue),
        };

    // The order of TasselliAssurance's fold.
    private static int Rank(AuthenticationAssurance level) =>
        level switch
        {
            AuthenticationAssurance.Primary => 1,
            AuthenticationAssurance.MultiFactor => 2,
            AuthenticationAssurance.PhishingResistant => 3,
            _ => 0,
        };

    // The human present, as export records it; else the access port's
    // subject key.
    private static async Task<(
        string? Subject,
        string? OnBehalfOf
    )> InspectorAsync(HttpContext http)
    {
        if (
            http.RequestServices.GetService<IAuditActorSource>() is { } source
            && await source.GetCurrentAsync(http.RequestAborted)
                is { Kind: AuditActorKind.User } actor
        )
        {
            return (Key(actor.SubjectKey), Key(actor.OnBehalfOfKey));
        }
        return (
            Key(
                (http.Items[typeof(AuditReader)] as AuditReader)?.SubjectKey
                    ?? http.User.FindFirstValue(ClaimTypes.NameIdentifier)
            ),
            null
        );
    }

    private static string? Key(string? value) =>
        value is { Length: > 0 and <= 128 } ? value : null;

    private static IResult Invalid() =>
        Result
            .Failure(
                Error.Failure(
                    AuditErrorCodes.InvalidValue,
                    "The partition, query or cursor is not valid."
                )
            )
            .ToApiResult();

    private static IResult NotFound() =>
        Result
            .Failure(Error.NotFound(NotFoundCode, "No such audit entries."))
            .ToApiResult();

    // Collects the conventions of RequireStepUp and applies them to a probe
    // endpoint, as building the group would.
    private sealed class ConventionProbe : IEndpointConventionBuilder
    {
        private readonly List<Action<EndpointBuilder>> _conventions = [];
        private readonly List<Action<EndpointBuilder>> _finally = [];

        public void Add(Action<EndpointBuilder> convention) =>
            _conventions.Add(convention);

        public void Finally(Action<EndpointBuilder> finallyConvention) =>
            _finally.Add(finallyConvention);

        public IEnumerable<object> Build()
        {
            var endpoint = new RouteEndpointBuilder(
                _ => Task.CompletedTask,
                RoutePatternFactory.Parse("/"),
                0
            );
            foreach (Action<EndpointBuilder> convention in _conventions)
            {
                convention(endpoint);
            }
            foreach (Action<EndpointBuilder> convention in _finally)
            {
                convention(endpoint);
            }
            return endpoint.Metadata;
        }
    }
}
