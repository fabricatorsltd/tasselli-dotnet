using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Tasselli.Application.Notifications;
using Tasselli.Kernel.AspNetCore;
using Tasselli.Kernel.Common;

namespace Tasselli.Workflows.AspNetCore;

/// <summary>The routes MapTasselliWorkflows maps.</summary>
/// <param name="Group">Every route; carries the authorization and rate limiting policies.</param>
/// <param name="Publish">POST /workflows/{id}/publish. Add to it what a publication needs, such as RequireTasselliAssurance or an RFC 0001 confirmation: its handler spends the ticket after its own checks and before the effect, and only when the endpoint declares an action.</param>
public sealed record WorkflowRoutes(
    RouteGroupBuilder Group,
    RouteHandlerBuilder Publish
);

/// <summary>Maps the routes through which an administrator draws workflows.</summary>
public static class WorkflowEndpoints
{
    internal const int MaximumBodyBytes = 8192;

    // A definition and the members around it.
    private const int MaximumDraftBytes = WorkflowLimits.MaximumBytes + 1024;

    private static readonly JsonSerializerOptions Json = new(
        JsonSerializerDefaults.Web
    );

    private static readonly object Limits = new
    {
        bytes = WorkflowLimits.MaximumBytes,
        keyLength = WorkflowLimits.MaximumKeyLength,
        languages = WorkflowLimits.MaximumLanguages,
        states = WorkflowLimits.MaximumStates,
        transitions = WorkflowLimits.MaximumTransitions,
        who = WorkflowLimits.MaximumWho,
        conditions = WorkflowLimits.MaximumConditions,
        levels = WorkflowLimits.MaximumLevels,
        options = WorkflowLimits.MaximumOptions,
        effects = WorkflowLimits.MaximumEffects,
        recipients = WorkflowLimits.MaximumRecipients,
        titleLength = WorkflowLimits.MaximumTitleLength,
        textLength = WorkflowLimits.MaximumTextLength,
    };

    /// <summary>
    /// Maps the routes under prefix: GET /kinds, GET and POST /workflows,
    /// GET /workflows/{id}, PUT and DELETE /workflows/{id}/draft,
    /// POST /workflows/{id}/publish, GET /workflows/{id}/versions and
    /// /workflows/{id}/versions/{number}. Every route takes ?scope=, requires
    /// the named authorization and rate limiting policies and then
    /// IWorkflowAccess.CanManageAsync for the kind; a false answer is 404
    /// Workflows.NotFound, the same body as an unknown id. The lists hold only
    /// the kinds the caller may manage, and are that 404 when there is none.
    /// Every answer carries Cache-Control: no-store, in the Tasselli result
    /// envelope. A body is a JSON object of at most 8 KiB, or for a draft
    /// WorkflowLimits.MaximumBytes with 1 KiB around the definition; one that
    /// cannot be read is 400 Workflows.InvalidRequest. The session handler
    /// checks the CSRF header on browser writes before any route runs. A blank
    /// name throws ArgumentException; a missing AddTasselliWorkflowStore or
    /// IWorkflowAccess throws InvalidOperationException.
    /// </summary>
    /// <param name="endpoints">The route builder.</param>
    /// <param name="prefix">The route prefix.</param>
    /// <param name="authorizationPolicy">The authorization policy of every route.</param>
    /// <param name="rateLimitPolicy">The rate limiting policy of every route.</param>
    /// <returns>The group and the route that publishes.</returns>
    public static WorkflowRoutes MapTasselliWorkflows(
        this IEndpointRouteBuilder endpoints,
        string prefix,
        string authorizationPolicy,
        string rateLimitPolicy
    )
    {
        ArgumentNullException.ThrowIfNull(endpoints);
        ArgumentException.ThrowIfNullOrWhiteSpace(prefix);
        ArgumentException.ThrowIfNullOrWhiteSpace(authorizationPolicy);
        ArgumentException.ThrowIfNullOrWhiteSpace(rateLimitPolicy);
        IServiceProviderIsService services =
            endpoints.ServiceProvider.GetRequiredService<IServiceProviderIsService>();
        if (
            !services.IsService(typeof(IWorkflowManagement))
            || !services.IsService(typeof(IWorkflowAccess))
        )
        {
            throw new InvalidOperationException(
                "MapTasselliWorkflows requires AddTasselliWorkflows, AddTasselliWorkflowStore and an IWorkflowAccess."
            );
        }
        RouteGroupBuilder group = endpoints.MapGroup(prefix);
        group.RequireAuthorization(authorizationPolicy);
        group.RequireDeclaredRateLimit(rateLimitPolicy);

        group.MapGet(
            "/kinds",
            (
                HttpContext http,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, () => KindsAsync(http, management, access))
        );
        group.MapGet(
            "/workflows",
            (
                HttpContext http,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, IReadOnlyList<string> allowed) =
                        await AllowedAsync(http, management, access);
                    IReadOnlyList<WorkflowSummary> list =
                        await management.ListAsync(scope, http.RequestAborted);
                    return Ok(
                        new
                        {
                            workflows = list.Where(workflow =>
                                    allowed.Contains(workflow.Kind)
                                )
                                .Select(Shape),
                        }
                    );
                })
        );
        group.MapPost(
            "/workflows",
            (
                HttpContext http,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, IReadOnlyList<string> allowed) =
                        await AllowedAsync(http, management, access);
                    JsonElement body = await ReadObjectAsync(
                        http,
                        MaximumBodyBytes
                    );
                    string kind = Text(body, "kind");
                    if (!allowed.Contains(kind))
                    {
                        throw new WorkflowException(WorkflowErrors.NotFound);
                    }
                    return Ok(
                        Shape(
                            await management.CreateAsync(
                                scope,
                                kind,
                                Text(body, "variant"),
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapGet(
            "/workflows/{id}",
            (
                HttpContext http,
                string id,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    return Ok(
                        Shape(
                            await management.GetAsync(
                                scope,
                                workflow.Id,
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapPut(
            "/workflows/{id}/draft",
            (
                HttpContext http,
                string id,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    JsonElement body = await ReadObjectAsync(
                        http,
                        MaximumDraftBytes
                    );
                    int revision = Revision(body);
                    if (
                        !body.TryGetProperty(
                            "definition",
                            out JsonElement definition
                        )
                    )
                    {
                        throw Unreadable();
                    }
                    return Ok(
                        Shape(
                            await management.SaveDraftAsync(
                                scope,
                                workflow.Id,
                                revision,
                                definition,
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapDelete(
            "/workflows/{id}/draft",
            (
                HttpContext http,
                string id,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    await management.DiscardDraftAsync(
                        scope,
                        workflow.Id,
                        Number(Single(http, "revision")) ?? throw Unreadable(),
                        http.RequestAborted
                    );
                    return Results.NoContent();
                })
        );
        RouteHandlerBuilder publish = group.MapPost(
            "/workflows/{id}/publish",
            (
                WorkflowPublishInput input,
                HttpContext http,
                string id,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    int revision = input.Revision ?? throw Unreadable();
                    if (workflow.Revision != revision || !workflow.HasDraft)
                    {
                        throw new WorkflowException(
                            WorkflowErrors.DraftChanged
                        );
                    }
                    await SpendTicketAsync(http);
                    return Ok(
                        Shape(
                            await management.PublishAsync(
                                scope,
                                workflow.Id,
                                revision,
                                http.RequestAborted
                            )
                        )
                    );
                })
        );
        group.MapGet(
            "/workflows/{id}/versions",
            (
                HttpContext http,
                string id,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    IReadOnlyList<WorkflowVersion> versions =
                        await management.VersionsAsync(
                            scope,
                            workflow.Id,
                            http.RequestAborted
                        );
                    return Ok(new { versions = versions.Select(Shape) });
                })
        );
        group.MapGet(
            "/workflows/{id}/versions/{number}",
            (
                HttpContext http,
                string id,
                string number,
                IWorkflowManagement management,
                IWorkflowAccess access
            ) => RunAsync(http, async () =>
                {
                    (string scope, WorkflowSummary workflow) =
                        await RequireAsync(http, id, management, access);
                    int version = Number(number)
                        ?? throw new WorkflowException(WorkflowErrors.NotFound);
                    return Ok(
                        new
                        {
                            number = version,
                            definition = await management.VersionAsync(
                                scope,
                                workflow.Id,
                                version,
                                http.RequestAborted
                            ),
                        }
                    );
                })
        );
        return new WorkflowRoutes(group, publish);
    }

    // A missing or repeated scope is no scope.
    internal static string? Scope(HttpContext http) =>
        http.Request.Query.TryGetValue("scope", out StringValues values)
        && values.Count == 1
        && NotificationKeys.IsScope(values[0])
        && !NotificationKeys.IsReservedScope(values[0]!)
            ? values[0]
            : null;

    internal static Guid? Identifier(string? text) =>
        Guid.TryParseExact(text, "D", out Guid id) ? id : null;

    // A workflow the caller may manage. Only then is the host asked for roles, fields and options. The kind is known
    // after the read, so someone who manages no kind of the scope is refused before its database is opened. An unknown
    // id, one of another scope and a refusal are the same.
    internal static async Task<WorkflowSummary> RequireAsync(
        IWorkflowManagement management,
        IWorkflowAccess access,
        ClaimsPrincipal user,
        string? scope,
        Guid? id,
        CancellationToken cancellationToken
    ) =>
        scope is not null
        && id is { } workflow
        && await AllowedAsync(
            management,
            access,
            user,
            scope,
            cancellationToken
        )
            is { Count: > 0 } allowed
        && await management.FindAsync(scope, workflow, cancellationToken)
            is { } found
        && allowed.Contains(found.Kind)
            ? found
            : throw new WorkflowException(WorkflowErrors.NotFound);

    // Writes take a JSON object, so a form post never reaches the store.
    internal static async Task<JsonElement> ReadObjectAsync(
        HttpContext http,
        int maximum
    )
    {
        if (!http.Request.HasJsonContentType())
        {
            throw Unreadable();
        }
        try
        {
            using var body = new MemoryStream();
            byte[] buffer = new byte[4096];
            int read;
            while (
                (
                    read = await http.Request.Body.ReadAsync(
                        buffer,
                        http.RequestAborted
                    )
                ) > 0
            )
            {
                if (body.Length + read > maximum)
                {
                    throw maximum == MaximumDraftBytes
                        ? TooLarge()
                        : Unreadable();
                }
                await body.WriteAsync(
                    buffer.AsMemory(0, read),
                    http.RequestAborted
                );
            }
            // A repeated property is invalid input, so what a person confirmed is never another value.
            using var document = JsonDocument.Parse(
                body.GetBuffer().AsMemory(0, (int)body.Length),
                new JsonDocumentOptions { AllowDuplicateProperties = false }
            );
            return document.RootElement.ValueKind == JsonValueKind.Object
                ? document.RootElement.Clone()
                : throw Unreadable();
        }
        // The last one is for a name that is no valid Unicode.
        catch (Exception error)
            when (error
                    is JsonException
                        or BadHttpRequestException
                        or InvalidOperationException
            )
        {
            throw Unreadable();
        }
    }

    internal static int Revision(JsonElement body) =>
        body.TryGetProperty("revision", out JsonElement value)
        && value.ValueKind == JsonValueKind.Number
        && value.TryGetInt32(out int revision)
        && revision is >= 0 and < int.MaxValue
            ? revision
            : throw Unreadable();

    private static WorkflowException Unreadable() =>
        new(WorkflowErrors.InvalidRequest);

    // The same answer as for a definition that is only just too large.
    private static WorkflowException TooLarge() =>
        new([
            new WorkflowProblem(
                WorkflowProblems.TooLarge,
                "$",
                "The definition is too large."
            )
            {
                Max = WorkflowLimits.MaximumBytes,
            },
        ]);

    private static async Task<IResult> KindsAsync(
        HttpContext http,
        IWorkflowManagement management,
        IWorkflowAccess access
    )
    {
        (string scope, IReadOnlyList<string> allowed) = await AllowedAsync(
            http,
            management,
            access
        );
        string? variant = Single(http, "variant");
        var kinds = new List<object>(allowed.Count);
        foreach (string kind in allowed)
        {
            try
            {
                kinds.Add(
                    Shape(
                        await management.KindAsync(
                            scope,
                            kind,
                            variant,
                            http.RequestAborted
                        )
                    )
                );
            }
            catch (WorkflowException error)
                when (error.Code == WorkflowErrors.NotFound)
            {
                // The database of the scope holds no entity of this kind.
            }
        }
        return kinds.Count == 0
            ? throw new WorkflowException(WorkflowErrors.NotFound)
            : Ok(new { kinds, limits = Limits });
    }

    private static async Task<(
        string Scope,
        WorkflowSummary Workflow
    )> RequireAsync(
        HttpContext http,
        string id,
        IWorkflowManagement management,
        IWorkflowAccess access
    )
    {
        string? scope = Scope(http);
        WorkflowSummary workflow = await RequireAsync(
            management,
            access,
            http.User,
            scope,
            Identifier(id),
            http.RequestAborted
        );
        return (scope!, workflow);
    }

    // The kinds the caller may manage in the scope, at least one.
    private static async Task<(
        string Scope,
        IReadOnlyList<string> Kinds
    )> AllowedAsync(
        HttpContext http,
        IWorkflowManagement management,
        IWorkflowAccess access
    )
    {
        string scope = Scope(http)
            ?? throw new WorkflowException(WorkflowErrors.NotFound);
        IReadOnlyList<string> kinds = await AllowedAsync(
            management,
            access,
            http.User,
            scope,
            http.RequestAborted
        );
        return kinds.Count == 0
            ? throw new WorkflowException(WorkflowErrors.NotFound)
            : (scope, kinds);
    }

    private static async Task<IReadOnlyList<string>> AllowedAsync(
        IWorkflowManagement management,
        IWorkflowAccess access,
        ClaimsPrincipal user,
        string scope,
        CancellationToken cancellationToken
    )
    {
        var kinds = new List<string>(management.Kinds.Count);
        foreach (string kind in management.Kinds)
        {
            if (
                await access.CanManageAsync(
                    user,
                    scope,
                    kind,
                    cancellationToken
                )
            )
            {
                kinds.Add(kind);
            }
        }
        return kinds;
    }

    // With an RFC 0001 action the ticket is spent here, after the checks of the route and before the effect; without
    // one nothing runs. A refusal of the consume leaves the handler for the confirmation filter.
    private static Task SpendTicketAsync(HttpContext http) =>
        http.Features.Get<ITasselliActionTicketFeature>() is { } ticket
            ? ticket.ConsumeAsync(http.RequestAborted)
            : Task.CompletedTask;

    private static async Task<IResult> RunAsync(
        HttpContext http,
        Func<Task<IResult>> action
    )
    {
        http.Response.Headers.CacheControl = "no-store";
        try
        {
            return await action();
        }
        // WrongStore has no client error: a programming error stays a 500.
        catch (WorkflowException error) when (error.ClientError is { } client)
        {
            return Result.Failure(client).ToApiResult();
        }
    }

    private static IResult Ok(object value) =>
        Results.Json(new ResultEnvelope<object>(true, value, null), Json);

    // A repeated query value is a malformed request.
    private static string? Single(HttpContext http, string name) =>
        http.Request.Query.TryGetValue(name, out StringValues values)
            ? values.Count == 1
                ? values[0]
                : throw Unreadable()
            : null;

    private static int? Number(string? text) =>
        int.TryParse(
            text,
            NumberStyles.None,
            CultureInfo.InvariantCulture,
            out int number
        )
        && number < int.MaxValue
            ? number
            : null;

    private static string Text(JsonElement body, string name)
    {
        if (
            !body.TryGetProperty(name, out JsonElement value)
            || value.ValueKind != JsonValueKind.String
        )
        {
            throw Unreadable();
        }
        try
        {
            return value.GetString()!;
        }
        // A text with half of a surrogate pair.
        catch (InvalidOperationException)
        {
            throw Unreadable();
        }
    }

    private static object Shape(WorkflowKindInfo kind) =>
        new
        {
            key = kind.Key,
            languages = kind.Languages,
            variants = kind.Variants.Select(Shape),
            fields = kind.Fields.Select(field => new
            {
                key = field.Key,
                label = field.Label,
                type = JsonNamingPolicy.CamelCase.ConvertName(
                    field.Type.ToString()
                ),
                options = field.Options.Select(Shape),
                operators = field.Operators,
                texts = field.Texts,
            }),
            permissions = kind.Permissions,
            roles = kind.Roles.Select(Shape),
            marks = kind.Marks.Select(Shape),
            triggers = kind.Triggers.Select(Shape),
            actions = kind.Actions.Select(action => new
            {
                key = action.Key,
                description = action.Description,
                permission = action.Permission,
                parameters = action.Parameters.Select(parameter => new
                {
                    key = parameter.Key,
                    label = parameter.Label,
                    options = parameter.Options.Select(Shape),
                }),
            }),
            webhooks = kind.Webhooks,
            notifications = kind.Notifications,
            mail = kind.Mail,
            startEffects = kind.StartEffects,
            overrides = kind.Overrides,
            maximumWorkflows = kind.MaximumWorkflows,
        };

    private static object Shape(WorkflowOption option) =>
        new { key = option.Key, label = option.Label };

    private static object Shape(WorkflowDeclaration declaration) =>
        new { key = declaration.Key, description = declaration.Description };

    private static object Shape(WorkflowSummary workflow) =>
        new
        {
            id = workflow.Id,
            kind = workflow.Kind,
            variant = workflow.Variant,
            version = workflow.Version is { } version ? Shape(version) : null,
            revision = workflow.Revision,
            hasDraft = workflow.HasDraft,
        };

    private static object Shape(WorkflowVersion version) =>
        new { number = version.Number, at = version.At };

    private static object Shape(WorkflowDetail detail) =>
        new
        {
            workflow = Shape(detail.Summary),
            current = Shape(detail.Current),
            draft = Shape(detail.Draft),
        };

    private static object? Shape(WorkflowContent? content) =>
        content is null
            ? null
            : new
            {
                definition = content.Definition,
                problems = content.Problems.Select(problem => new
                {
                    code = problem.Code,
                    path = problem.Path,
                    description = problem.Description,
                    max = problem.Max,
                }),
            };
}
