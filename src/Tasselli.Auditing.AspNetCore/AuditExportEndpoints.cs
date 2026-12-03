using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Auditing.AspNetCore;

/// <summary>Permission names and the rate limiting policy the host defines; none has a default.</summary>
public sealed class AuditExportRouteOptions
{
    public string Prefix { get; set; } = "/audit";

    /// <summary>Required for GET /audit/{stream}/export.</summary>
    public string ExportPermission { get; set; } = "";

    /// <summary>Required for POST /audit/{stream}/verify.</summary>
    public string VerifyPermission { get; set; } = "";

    /// <summary>Required in addition to ExportPermission when protected=true.</summary>
    public string ProtectedValuesPermission { get; set; } = "";

    /// <summary>
    /// Optional: the rate limiting policy of GET {prefix}/{stream}/export. It
    /// runs on every export, so a policy that limits protected exports only
    /// partitions on the presence of the protected query parameter (its value
    /// is parsed ignoring case). Empty: protected=true is refused with 403 and
    /// plain exports run no policy.
    /// </summary>
    public string ProtectedExportRateLimitPolicy { get; set; } = "";

    /// <summary>
    /// Optional, admin-only: required in addition to the export or verify
    /// permission for the database query parameter, which reaches an
    /// unprefixed legacy Records chain in the tenant database with that
    /// index. Empty: the parameter is refused with 400.
    /// </summary>
    public string LegacyChainPermission { get; set; } = "";

    /// <summary>
    /// Required: applies the fresh step-up the routes demand, for example
    /// routes => routes.RequireTasselliAssurance(AuthenticationAssurance.MultiFactor, TimeSpan.FromMinutes(5)).
    /// Each request also checks that the assurance wrapper enforced a
    /// requirement (IAssuranceVerifiedFeature) and fails otherwise; declared
    /// metadata alone does not count. An export with protected=true is
    /// refused with 403 unless that requirement is at least MultiFactor
    /// within 15 minutes, the reveal floor.
    /// </summary>
    public Action<IEndpointConventionBuilder>? RequireStepUp { get; set; }
}

/// <summary>
/// Optional body of POST {prefix}/{stream}/verify?partition=. Trusted
/// checkpoints are copies kept outside the database (anchor receipts,
/// earlier exports): they bound what deleted checkpoints can hide. At most
/// MaxTrustedCheckpoints are accepted; more fail with 400.
/// </summary>
public sealed record AuditVerifyInput(
    long? FromSequence = null,
    long? ToSequence = null,
    IReadOnlyList<AuditCheckpoint>? TrustedCheckpoints = null
)
{
    /// <summary>Each one costs a signature check.</summary>
    public const int MaxTrustedCheckpoints = 256;
}

public static class AuditExportEndpoints
{
    private const string ProtectedExportAction = "tasselli.audit-export";

    /// <summary>
    /// Maps GET {prefix}/{stream}/export and POST {prefix}/{stream}/verify
    /// behind the host's permissions; the permission binder sees the request
    /// (partition in the query) and decides per partition. The
    /// fresh step-up is mandatory: options.RequireStepUp is applied to the
    /// group and every request fails unless the assurance wrapper enforced a
    /// requirement on it. An export with protected=true also needs
    /// ProtectedValuesPermission and an enforced MultiFactor step-up within
    /// 15 minutes and ProtectedExportRateLimitPolicy, which every export then
    /// runs, and is refused under impersonation. Requires AddTasselliAuditExport and an
    /// IAuditInspectionRecorder.
    /// </summary>
    public static RouteGroupBuilder MapTasselliAuditExport(
        this IEndpointRouteBuilder endpoints,
        Action<AuditExportRouteOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new AuditExportRouteOptions();
        configure(options);
        foreach (
            string permission in new[]
            {
                options.ExportPermission,
                options.VerifyPermission,
                options.ProtectedValuesPermission,
            }
        )
        {
            if (string.IsNullOrWhiteSpace(permission))
            {
                throw new InvalidOperationException(
                    "MapTasselliAuditExport needs export, verify and protected-values permissions."
                );
            }
        }
        if (options.RequireStepUp is null)
        {
            throw new InvalidOperationException(
                "MapTasselliAuditExport needs RequireStepUp (for example RequireTasselliAssurance)."
            );
        }
        if (endpoints.ServiceProvider.GetService<IAuditExporter>() is null)
        {
            throw new InvalidOperationException(
                "MapTasselliAuditExport requires AddTasselliAuditExport."
            );
        }
        // Every export and verification is itself an access event (11.3).
        if (
            !endpoints
                .ServiceProvider.GetServices<IAuditInspectionRecorder>()
                .Any()
        )
        {
            throw new InvalidOperationException(
                "MapTasselliAuditExport requires an IAuditInspectionRecorder (AddTasselliAuditInspectionRecorder or AddTasselliAccessChain)."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(options.Prefix);
        options.RequireStepUp(group);
        // A plain export sets no minimum level: what the request met must be
        // a requirement the assurance wrapper enforced, never only declared
        // metadata. protected=true adds the reveal floor in the handler.
        group.AddEndpointFilter(
            (context, next) =>
                context.HttpContext.Features.Get<IAssuranceVerifiedFeature>()
                    is not null
                    ? next(context)
                    : throw new InvalidOperationException(
                        "The audit routes require an enforced step-up assurance requirement."
                    )
        );
        group
            .MapGet(
                "/{stream}/export",
                async (
                    HttpContext http,
                    string stream,
                    string partition,
                    string? format,
                    long? from,
                    long? to,
                    DateTimeOffset? fromUtc,
                    DateTimeOffset? toUtc,
                    bool? @protected,
                    short? database
                ) =>
                {
                    if (
                        ChainId(stream, partition) is not { } chainId
                        || Format(format) is not { } kind
                    )
                    {
                        return Results.BadRequest();
                    }
                    if (@protected == true && stream == "access")
                    {
                        // Access events carry no protected values.
                        return Results.BadRequest();
                    }
                    if (
                        @protected == true
                        && string.IsNullOrWhiteSpace(
                            options.ProtectedExportRateLimitPolicy
                        )
                    )
                    {
                        // No rate limit named: protected exports are off.
                        return Result
                            .Failure(
                                Error.Forbidden(
                                    "Audit.ProtectedExportUnavailable",
                                    "Exporting protected values needs a rate limiting policy."
                                )
                            )
                            .ToApiResult();
                    }
                    if (
                        @protected == true
                        && await AuditEntryEndpoints.ImpersonatingAsync(http)
                    )
                    {
                        // As reveal: the same plaintext, never on behalf of
                        // someone else, whatever the step-up convention allows.
                        return Result
                            .Failure(
                                new ImpersonationRefusedError(
                                    ProtectedExportAction,
                                    null
                                )
                            )
                            .ToApiResult();
                    }
                    if (
                        @protected == true
                        && !(
                            http.Features.Get<IAssuranceVerifiedFeature>()
                                is { } verified
                            && AuditEntryEndpoints.MeetsFloor(
                                [verified.Requirement],
                                AuditEntryRouteOptions.MaximumRevealAge
                            )
                        )
                    )
                    {
                        return Result
                            .Failure(
                                Error.Forbidden(
                                    "Audit.ProtectedExportStepUpTooWeak",
                                    "Exporting protected values needs an enforced MultiFactor step-up within 15 minutes."
                                )
                            )
                            .ToApiResult();
                    }
                    if (
                        @protected == true
                        && !await GrantedAsync(
                            http,
                            options.ProtectedValuesPermission
                        )
                    )
                    {
                        return Results.Forbid();
                    }
                    if (
                        await SourceAsync(http, options, chainId, database) is
                        { Refused: { } refused }
                    )
                    {
                        return refused;
                    }
                    (string? subject, string? onBehalfOf) =
                        await InspectorAsync(http);
                    var request = new AuditExportRequest(chainId, kind)
                    {
                        FromSequence = from,
                        ToSequence = to,
                        FromUtc = fromUtc,
                        ToUtc = toUtc,
                        IncludeProtectedValues = @protected == true,
                        ExporterSubject = subject,
                        ExporterOnBehalfOf = onBehalfOf,
                        Database = database,
                    };
                    http.Response.ContentType =
                        kind == AuditExportFormat.Csv
                            ? "text/csv; charset=utf-8"
                            : "application/x-ndjson";
                    http.Response.Headers.ContentDisposition =
                        $"attachment; filename=\"audit-{chainId.Replace(':', '-')}.{(kind == AuditExportFormat.Csv ? "csv" : "jsonl")}\"";
                    http.Response.Headers.CacheControl = "no-store";
                    await http
                        .RequestServices.GetRequiredService<IAuditExporter>()
                        .ExportAsync(
                            http.Response.Body,
                            request,
                            http.RequestAborted
                        );
                    return Results.Empty;
                }
            )
            .RequireTasselliPermission(options.ExportPermission)
            .WithMetadata(
                string.IsNullOrWhiteSpace(
                    options.ProtectedExportRateLimitPolicy
                )
                    ? []
                    :
                    [
                        new EnableRateLimitingAttribute(
                            options.ProtectedExportRateLimitPolicy
                        ),
                    ]
            );
        group
            .MapPost(
                "/{stream}/verify",
                async (
                    HttpContext http,
                    string stream,
                    string partition,
                    short? database,
                    AuditVerifyInput? input
                ) =>
                {
                    // The partition is in the query, so the permission
                    // binder sees it before the handler runs.
                    if (ChainId(stream, partition) is not { } chainId)
                    {
                        return Results.BadRequest();
                    }
                    input ??= new AuditVerifyInput();
                    if (
                        input.TrustedCheckpoints?.Count
                        > AuditVerifyInput.MaxTrustedCheckpoints
                    )
                    {
                        return Results.BadRequest();
                    }
                    IServiceProvider services = http.RequestServices;
                    (IAuditChainSource? source, IResult? refused) =
                        await SourceAsync(http, options, chainId, database);
                    if (source is null)
                    {
                        return refused!;
                    }
                    AuditVerificationKeys keys =
                        services.GetService<AuditVerificationKeys>()
                        ?? new AuditVerificationKeys(
                            [],
                            services.GetService<IAuditCheckpointSigner>()
                        );
                    // A retired chain's origin is checked with the
                    // retention keys and minimum retention, and its time
                    // against the Audit.Retired seal in the access chain.
                    IAuditChainSource? access =
                        services.GetService<IAuditChainSources>() is { } chains
                            ? await chains.ForChainAsync(
                                AuditChains.ChainId(
                                    AuditStream.Access,
                                    partition
                                ),
                                http.RequestAborted
                            )
                            : null;
                    AuditVerificationReport report = await services
                        .GetRequiredService<AuditChainVerifier>()
                        .VerifySourceAsync(
                            source,
                            chainId,
                            keys.Keys,
                            new AuditVerificationOptions
                            {
                                FromSequence = input.FromSequence ?? 1,
                                ToSequence = input.ToSequence,
                                RetentionKeys = keys.RetentionKeys,
                                MinimumRetention = keys.MinimumRetention,
                                AccessSource = access,
                                TrustedCheckpoints =
                                [
                                    .. (
                                        input.TrustedCheckpoints ?? []
                                    ).OfType<AuditCheckpoint>(),
                                ],
                            },
                            http.RequestAborted
                        );
                    (string? subject, string? onBehalfOf) =
                        await InspectorAsync(http);
                    var inspection = new AuditInspection(
                        AuditInspection.Verified,
                        chainId,
                        report.FromSequence,
                        report.LastSequence
                    )
                    {
                        SubjectKey = subject,
                        OnBehalfOfKey = onBehalfOf,
                        Database = database,
                    };
                    foreach (
                        IAuditInspectionRecorder recorder in services.GetServices<IAuditInspectionRecorder>()
                    )
                    {
                        await recorder.RecordAsync(
                            inspection,
                            http.RequestAborted
                        );
                    }
                    return Results.Ok(report);
                }
            )
            .RequireTasselliPermission(options.VerifyPermission);
        return group;
    }

    private static string? ChainId(string stream, string partition)
    {
        AuditStream? parsed = stream switch
        {
            "records" => AuditStream.Records,
            "access" => AuditStream.Access,
            _ => null,
        };
        return parsed is { } value && AuditChains.IsValidPartition(partition)
            ? AuditChains.ChainId(value, partition)
            : null;
    }

    // Legacy reach: only for an unprefixed Records partition, only when the
    // host configured LegacyChainPermission and the caller holds it; the
    // checks run before anything is read or recorded. 404 when no source or
    // database holds the chain.
    private static async Task<(
        IAuditChainSource? Source,
        IResult? Refused
    )> SourceAsync(
        HttpContext http,
        AuditExportRouteOptions options,
        string chainId,
        short? database
    )
    {
        if (database is { } index)
        {
            if (
                string.IsNullOrWhiteSpace(options.LegacyChainPermission)
                || index < 0
                || !AuditChains.TryParse(
                    chainId,
                    out AuditStream stream,
                    out string partition
                )
                || stream != AuditStream.Records
                || AuditPartitions.IsPrefixed(partition)
            )
            {
                return (null, Results.BadRequest());
            }
            if (!await GrantedAsync(http, options.LegacyChainPermission))
            {
                return (null, Results.Forbid());
            }
        }
        IServiceProvider services = http.RequestServices;
        IAuditChainSources chains = services.GetService<IAuditChainSources>()
            ?? new AuditChainSources(services.GetServices<IAuditChainSource>());
        IAuditChainSource? source = database is { } value
            ? await chains.ForDatabaseAsync(chainId, value, http.RequestAborted)
            : await chains.ForChainAsync(chainId, http.RequestAborted);
        return source is null ? (null, Results.NotFound()) : (source, null);
    }

    private static async Task<bool> GrantedAsync(
        HttpContext http,
        string permission
    ) =>
        (
            await http
                .RequestServices.GetRequiredService<IAuthorizationService>()
                .AuthorizeAsync(
                    http.User,
                    http,
                    new TasselliPermissionRequirement(permission)
                )
        ).Succeeded;

    private static AuditExportFormat? Format(string? format) =>
        format switch
        {
            null or "jsonl" => AuditExportFormat.JsonLines,
            "csv" => AuditExportFormat.Csv,
            _ => null,
        };

    // The human present: the registered IAuditActorSource (the Tasselli
    // session actor names the staff member of an impersonation session and
    // the impersonated subject as on-behalf-of), else the signed-in subject.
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
        return (Subject(http.User), null);
    }

    private static string? Key(string? value) =>
        value is { Length: <= 128 } ? value : null;

    private static string? Subject(ClaimsPrincipal user) =>
        user.FindFirstValue(ClaimTypes.NameIdentifier)
            is { Length: <= 128 } subject
            ? subject
            : null;
}
