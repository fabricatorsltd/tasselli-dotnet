using Microsoft.AspNetCore.Http;
using Microsoft.Net.Http.Headers;
using Tasselli.Kernel.Common;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Conditional writes with If-Match (RFC 9110). The current ETag is the opaque tag of the resource without quotes,
/// such as its version as invariant text; Tasselli adds the quotes on the wire.
/// </summary>
public static class ConditionalRequests
{
    /// <summary>
    /// Checks the If-Match header of a write against the current ETag of the resource. A missing header answers 428
    /// Precondition.Required when required, and passes otherwise. "*" matches any current resource. Entity tags are
    /// compared strongly, so a weak tag never matches. No match, "*" without a current resource, "*" in a list and a
    /// malformed header answer 412 Precondition.Failed.
    /// </summary>
    /// <param name="request">The request of the write.</param>
    /// <param name="currentTag">The opaque tag of the current resource without quotes; null when it does not exist.</param>
    /// <param name="required">Whether a write without If-Match is refused.</param>
    /// <returns>A success when the write may proceed.</returns>
    public static Result CheckIfMatch(
        this HttpRequest request,
        string? currentTag,
        bool required = true
    )
    {
        ArgumentNullException.ThrowIfNull(request);
        string? current = currentTag is null
            ? null
            : Quote(currentTag, nameof(currentTag));
        if (
            !request.Headers.TryGetValue(
                HeaderNames.IfMatch,
                out Microsoft.Extensions.Primitives.StringValues values
            )
        )
        {
            return required
                ? Result.Failure(new PreconditionRequiredError())
                : Result.Success();
        }
        if (
            !EntityTagHeaderValue.TryParseStrictList(
                values,
                out IList<EntityTagHeaderValue>? tags
            )
        )
        {
            return Failed();
        }
        if (tags.Count == 1 && tags[0].Equals(EntityTagHeaderValue.Any))
        {
            return current is null ? Failed() : Result.Success();
        }
        foreach (EntityTagHeaderValue tag in tags)
        {
            if (tag.Equals(EntityTagHeaderValue.Any))
            {
                return Failed();
            }
        }
        return
            current is not null
            && tags.Any(tag =>
                !tag.IsWeak && tag.Tag.Equals(current, StringComparison.Ordinal)
            )
            ? Result.Success()
            : Failed();
    }

    /// <summary>Sets the strong ETag response header from the opaque tag of the resource.</summary>
    /// <param name="response">The response.</param>
    /// <param name="currentTag">The opaque tag without quotes.</param>
    public static void SetEntityTag(
        this HttpResponse response,
        string currentTag
    )
    {
        ArgumentNullException.ThrowIfNull(response);
        response.Headers.ETag = Quote(currentTag, nameof(currentTag));
    }

    private static string Quote(string tag, string name)
    {
        ArgumentNullException.ThrowIfNull(tag, name);
        if (tag.Any(character => character is not ('!' or >= '#' and <= '~')))
        {
            throw new ArgumentException(
                "An entity tag holds only visible ASCII characters other than the double quote.",
                name
            );
        }
        return "\"" + tag + "\"";
    }

    private static Result Failed() =>
        Result.Failure(new PreconditionFailedError());
}
