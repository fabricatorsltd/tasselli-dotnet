using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

namespace Tasselli.Webhooks.AspNetCore;

/// <summary>
/// What a route of WebhookRoutes.Changes receives, bound before the endpoint filters run so that an RFC 0001
/// Describe can bind it to the ticket. It is the first parameter of each of those handlers:
/// ActionResolutionContext.Argument&lt;WebhookWriteInput&gt;(0) returns it. A body that cannot be read is kept
/// and refused by the route where it read the body before, so a host without confirmation sees the same answers.
/// </summary>
public sealed class WebhookWriteInput
{
    private const int MaximumDisplayNameLength = 200;

    private readonly HttpContext _http;
    private readonly bool _hasId;
    private readonly JsonElement _body;
    private readonly ExceptionDispatchInfo? _failure;

    private WebhookWriteInput(
        HttpContext http,
        JsonElement body,
        ExceptionDispatchInfo? failure
    )
    {
        _http = http;
        _body = body;
        _failure = failure;
        Scope =
            http.Request.Query.TryGetValue("scope", out StringValues values)
            && values.Count == 1
            && WebhookKeys.IsScope(values[0])
                ? values[0]
                : null;
        object? id = http.GetRouteValue("id");
        _hasId = id is not null;
        SubscriptionId =
            id is string text && Guid.TryParseExact(text, "D", out Guid parsed)
                ? parsed
                : null;
        Body = failure is null ? body.GetRawText() : null;
    }

    /// <summary>The single ?scope= value when it is a webhook scope; otherwise null.</summary>
    public string? Scope { get; }

    /// <summary>The {id} of the route when it is a GUID in the D format; null on create and for a malformed id.</summary>
    public Guid? SubscriptionId { get; }

    /// <summary>
    /// The JSON object the request sent, at most 8 KiB, as raw text; null when the body is not one. The route
    /// refuses such a request with 400 Webhooks.Invalid, or 404 Webhooks.NotFound, before any ticket is spent;
    /// under RFC 0001 confirmation a target that ResolveAsync returns as null gets the empty 404 of the
    /// confirmation filter first.
    /// </summary>
    public string? Body { get; }

    /// <summary>Reads the input of the request; never null and never throws for a bad body.</summary>
    public static async ValueTask<WebhookWriteInput?> BindAsync(
        HttpContext context
    )
    {
        ArgumentNullException.ThrowIfNull(context);
        try
        {
            return new(
                context,
                await WebhookEndpoints.ReadObjectAsync(context),
                null
            );
        }
        catch (Exception error)
        {
            return new(context, default, ExceptionDispatchInfo.Capture(error));
        }
    }

    /// <summary>
    /// What the write changes, as the routes check it: null when the scope is missing, invalid or not one that
    /// IWebhookAccess.CanManageAsync lets user manage, and when the subscription is malformed, unknown or of
    /// another scope. On create the target is the scope. Use it in the Resolve of RFC 0001, with the session
    /// principal of ActionResolutionContext.User.
    /// </summary>
    public async Task<WebhookWriteTarget?> ResolveAsync(
        ClaimsPrincipal user,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(user);
        IServiceProvider services = _http.RequestServices;
        if (
            Scope is null
            || !await services
                .GetRequiredService<IWebhookAccess>()
                .CanManageAsync(user, Scope, cancellationToken)
        )
        {
            return null;
        }
        if (!_hasId)
        {
            return new WebhookWriteTarget("0", Scope);
        }
        if (SubscriptionId is not { } id)
        {
            return null;
        }
        WebhookSubscription? subscription = await services
            .GetRequiredService<IWebhookSubscriptions>()
            .GetAsync(Scope, id, cancellationToken);
        if (subscription is null)
        {
            return null;
        }
        string host = subscription.Url.IdnHost;
        return new WebhookWriteTarget(
            subscription.Version.ToString(CultureInfo.InvariantCulture),
            host.Length <= MaximumDisplayNameLength
                ? host
                : host[..MaximumDisplayNameLength]
        );
    }

    /// <summary>Redacted: the body may carry a URL with a token.</summary>
    public override string ToString() => "[webhook write input]";

    // The body, or the refusal it would have met where the route read it.
    internal JsonElement Read()
    {
        _failure?.Throw();
        return _body;
    }
}

/// <summary>The resource a write of WebhookRoutes.Changes changes, for an RFC 0001 Resolve.</summary>
/// <param name="Version">The subscription version as invariant text; "0" on create.</param>
/// <param name="DisplayName">The host of the subscription URL, at most 200 characters; the scope on create.</param>
public sealed record WebhookWriteTarget(string Version, string DisplayName);
