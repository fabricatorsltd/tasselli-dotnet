using System.Globalization;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;

namespace Tasselli.Workflows.AspNetCore;

/// <summary>
/// What WorkflowRoutes.Publish receives, bound before the endpoint filters run so that an RFC 0001 Describe can bind
/// it to the ticket. It is the first parameter of the handler:
/// ActionResolutionContext.Argument&lt;WorkflowPublishInput&gt;(0) returns it.
/// </summary>
public sealed class WorkflowPublishInput
{
    private readonly HttpContext _http;

    /// <summary>The single ?scope= value when it is a workflow scope; otherwise null.</summary>
    public string? Scope { get; }

    /// <summary>The {id} of the route when it is a GUID in the D format; otherwise null.</summary>
    public Guid? WorkflowId { get; }

    /// <summary>The revision of the draft the person looked at; null when the body cannot be read, which the route refuses before any ticket is spent.</summary>
    public int? Revision { get; }

    private WorkflowPublishInput(HttpContext http, int? revision)
    {
        _http = http;
        Scope = WorkflowEndpoints.Scope(http);
        WorkflowId = WorkflowEndpoints.Identifier(
            http.GetRouteValue("id") as string
        );
        Revision = revision;
    }

    /// <summary>Reads the input of the request; never null and never throws for a bad body.</summary>
    public static async ValueTask<WorkflowPublishInput?> BindAsync(
        HttpContext context
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        int? revision = null;
        try
        {
            JsonElement body = await WorkflowEndpoints.ReadObjectAsync(
                context,
                WorkflowEndpoints.MaximumBodyBytes
            );
            revision = WorkflowEndpoints.Revision(body);
        }
        catch (WorkflowException)
        {
            // The route refuses it, after it asked for access.
        }
        return new(context, revision);
    }

    /// <summary>
    /// What gets published, as the route checks it: null when the scope is missing or invalid, when the workflow is
    /// malformed, unknown or of another scope, and when IWorkflowAccess.CanManageAsync does not let user manage its
    /// kind. Use it in the Resolve of RFC 0001, with the session principal of ActionResolutionContext.User.
    /// </summary>
    public async Task<WorkflowPublishTarget?> ResolveAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(user);
        IServiceProvider services = _http.RequestServices;
        try
        {
            WorkflowSummary workflow = await WorkflowEndpoints.RequireAsync(
                services.GetRequiredService<IWorkflowManagement>(),
                services.GetRequiredService<IWorkflowAccess>(),
                user,
                Scope,
                WorkflowId,
                cancellationToken
            );
            return new WorkflowPublishTarget(
                workflow.Revision.ToString(CultureInfo.InvariantCulture),
                workflow.Variant is { } variant
                    ? workflow.Kind + " / " + variant
                    : workflow.Kind
            );
        }
        catch (WorkflowException error)
            when (error.Code == WorkflowErrors.NotFound)
        {
            return null;
        }
    }
}

/// <summary>The workflow a publication changes, for an RFC 0001 Resolve.</summary>
/// <param name="Version">The revision of the draft as invariant text: a draft saved in the meantime is another one.</param>
/// <param name="DisplayName">The kind, and the variant when there is one.</param>
public sealed record WorkflowPublishTarget(string Version, string DisplayName);
