using System.Globalization;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Json;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Tasselli.Application.Auditing;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Auditing.AspNetCore;

/// <summary>The permission and the step-up of the verification routes; neither has a default.</summary>
public sealed class AuditVerificationRouteOptions
{
    public string Prefix { get; set; } = "/audit";

    /// <summary>Required for every route.</summary>
    public string VerifyPermission { get; set; } = "";

    /// <summary>
    /// Required: applies the fresh step-up POST demands, as
    /// AuditExportRouteOptions.RequireStepUp does. GET and DELETE ask for
    /// none.
    /// </summary>
    public Action<IEndpointConventionBuilder>? RequireStepUp { get; set; }
}

public static class AuditVerificationEndpoints
{
    private const int MaximumBodyBytes = 256 * 1024;
    private const int RetryAfterSeconds = 5;

    /// <summary>
    /// Maps POST {prefix}/{stream}/verifications, which answers 202 at once,
    /// and GET and DELETE {prefix}/{stream}/verifications/{id}, all behind
    /// VerifyPermission and with ?partition= for the permission binder. Only
    /// the person who started a verification reads or deletes it. Requires
    /// AddTasselliAuditVerifications.
    /// </summary>
    public static RouteGroupBuilder MapTasselliAuditVerifications(
        this IEndpointRouteBuilder endpoints,
        Action<AuditVerificationRouteOptions> configure
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentNullException.ThrowIfNull(configure);
        var options = new AuditVerificationRouteOptions();
        configure(options);
        if (
            string.IsNullOrWhiteSpace(options.VerifyPermission)
            || options.RequireStepUp is null
        )
        {
            throw new InvalidOperationException(
                "MapTasselliAuditVerifications needs VerifyPermission and RequireStepUp (for example RequireTasselliAssurance)."
            );
        }
        if (
            endpoints
                .ServiceProvider.GetService<IServiceProviderIsService>()
                ?.IsService(typeof(IAuditVerifications)) != true
        )
        {
            throw new InvalidOperationException(
                "MapTasselliAuditVerifications requires AddTasselliAuditVerifications."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(options.Prefix);
        group.AddEndpointFilter(
            (context, next) =>
            {
                context.HttpContext.Response.Headers.CacheControl = "no-store";
                return next(context);
            }
        );
        RouteHandlerBuilder start = group.MapPost(
            "/{stream}/verifications",
            (HttpContext http, string stream, string partition) =>
                StartAsync(http, stream, partition)
        );
        options.RequireStepUp(start);
        start
            .AddEndpointFilter(
                (context, next) =>
                    context.HttpContext.Features.Get<IAssuranceVerifiedFeature>()
                        is not null
                        ? next(context)
                        : throw new InvalidOperationException(
                            "The audit routes require an enforced step-up assurance requirement."
                        )
            )
            .RequireTasselliPermission(options.VerifyPermission);
        group
            .MapGet(
                "/{stream}/verifications/{id:guid}",
                (HttpContext http, string stream, string partition, Guid id) =>
                    FindAsync(http, stream, partition, id)
            )
            .RequireTasselliPermission(options.VerifyPermission);
        group
            .MapDelete(
                "/{stream}/verifications/{id:guid}",
                (HttpContext http, string stream, string partition, Guid id) =>
                    DeleteAsync(http, stream, partition, id)
            )
            .RequireTasselliPermission(options.VerifyPermission);
        return group;
    }

    private static async Task<IResult> StartAsync(
        HttpContext http,
        string stream,
        string partition
    )
    {
        // Legacy chains are verified on the synchronous route only.
        if (
            AuditExportEndpoints.ChainId(stream, partition) is not { } chainId
            || http.Request.Query.ContainsKey("database")
        )
        {
            return Results.BadRequest();
        }
        (AuditVerifyInput? input, IResult? invalid) = await ReadAsync(http);
        if (input is null)
        {
            return invalid!;
        }
        if (
            input.TrustedCheckpoints?.Count
            > AuditVerifyInput.MaxTrustedCheckpoints
        )
        {
            return Results.BadRequest();
        }
        (IAuditChainSource? source, IResult? refused) =
            await AuditExportEndpoints.SourceAsync(http, "", chainId, null);
        if (source is null)
        {
            return refused!;
        }
        if (await OwnerAsync(http) is not { } owner)
        {
            return Results.Forbid();
        }
        AuditVerificationStart started = await http
            .RequestServices.GetRequiredService<IAuditVerifications>()
            .StartAsync(
                new AuditVerificationRequest(chainId, owner)
                {
                    FromSequence = input.FromSequence,
                    ToSequence = input.ToSequence,
                    TrustedCheckpoints =
                    [
                        .. (
                            input.TrustedCheckpoints ?? []
                        ).OfType<AuditCheckpoint>(),
                    ],
                },
                http.RequestAborted
            );
        RetryLater(http);
        if (started.Status is not { } status)
        {
            // The address of the active one, which its owner may have lost.
            _ = AuditChains.TryParse(
                started.ActiveChainId,
                out AuditStream active,
                out string activePartition
            );
            return Results.Json(
                new ResultEnvelope<object>(
                    false,
                    new
                    {
                        id = started.ActiveId,
                        stream = active == AuditStream.Access
                            ? "access"
                            : "records",
                        partition = activePartition,
                    },
                    new RetryAfterError(
                        AuditErrorCodes.VerificationBusy,
                        "Another verification is waiting or running.",
                        RetryAfterSeconds
                    )
                )
                {
                    TraceId = TasselliTraceId.Get(http),
                },
                statusCode: StatusCodes.Status429TooManyRequests
            );
        }
        // Built from the request, so a path base or an outer group stays.
        http.Response.Headers.Location =
            http.Request.PathBase.ToUriComponent()
            + http.Request.Path.ToUriComponent().TrimEnd('/')
            + "/"
            + status.Id.ToString("D")
            + "?partition="
            + Uri.EscapeDataString(partition);
        return Results.Json(status, statusCode: StatusCodes.Status202Accepted);
    }

    private static async Task<IResult> FindAsync(
        HttpContext http,
        string stream,
        string partition,
        Guid id
    )
    {
        if (AuditExportEndpoints.ChainId(stream, partition) is not { } chainId)
        {
            return Results.BadRequest();
        }
        if (
            await OwnerAsync(http) is not { } owner
            || await http
                .RequestServices.GetRequiredService<IAuditVerifications>()
                .FindAsync(id, chainId, owner, http.RequestAborted)
                is not { } status
        )
        {
            return Results.NotFound();
        }
        if (
            status.State
            is AuditVerificationState.Waiting
                or AuditVerificationState.Running
        )
        {
            RetryLater(http);
        }
        return Results.Ok(status);
    }

    private static async Task<IResult> DeleteAsync(
        HttpContext http,
        string stream,
        string partition,
        Guid id
    )
    {
        if (AuditExportEndpoints.ChainId(stream, partition) is not { } chainId)
        {
            return Results.BadRequest();
        }
        return
            await OwnerAsync(http) is { } owner
            && await http
                .RequestServices.GetRequiredService<IAuditVerifications>()
                .DeleteAsync(id, chainId, owner, http.RequestAborted)
            ? Results.NoContent()
            : Results.NotFound();
    }

    private static async Task<AuditVerificationOwner?> OwnerAsync(
        HttpContext http
    )
    {
        (string? subject, string? onBehalfOf) =
            await AuditExportEndpoints.InspectorAsync(http);
        return string.IsNullOrEmpty(subject) ? null : new(subject, onBehalfOf);
    }

    private static void RetryLater(HttpContext http) =>
        http.Response.Headers.RetryAfter = RetryAfterSeconds.ToString(
            CultureInfo.InvariantCulture
        );

    // The optional body, read here so that its size is bounded before it is
    // parsed; otherwise it answers as the bound body of the synchronous route.
    private static async Task<(
        AuditVerifyInput? Input,
        IResult? Invalid
    )> ReadAsync(HttpContext http)
    {
        HttpRequest request = http.Request;
        IResult tooLarge = Results.StatusCode(
            StatusCodes.Status413PayloadTooLarge
        );
        if (request.ContentLength > MaximumBodyBytes)
        {
            return (null, tooLarge);
        }
        using var body = new MemoryStream();
        byte[] buffer = new byte[16 * 1024];
        int read;
        while (
            (read = await request.Body.ReadAsync(buffer, http.RequestAborted))
            > 0
        )
        {
            if (body.Length + read > MaximumBodyBytes)
            {
                return (null, tooLarge);
            }
            await body.WriteAsync(
                buffer.AsMemory(0, read),
                http.RequestAborted
            );
        }
        if (body.Length == 0)
        {
            return (new AuditVerifyInput(), null);
        }
        if (!request.HasJsonContentType())
        {
            return (
                null,
                Results.StatusCode(StatusCodes.Status415UnsupportedMediaType)
            );
        }
        body.Position = 0;
        try
        {
            return (
                await JsonSerializer.DeserializeAsync<AuditVerifyInput>(
                    body,
                    http.RequestServices.GetRequiredService<
                        IOptions<JsonOptions>
                    >().Value.SerializerOptions,
                    http.RequestAborted
                ) ?? new AuditVerifyInput(),
                null
            );
        }
        catch (JsonException)
        {
            return (null, Results.BadRequest());
        }
    }
}
