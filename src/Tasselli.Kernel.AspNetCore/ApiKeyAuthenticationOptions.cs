using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace Tasselli.Kernel.AspNetCore;

/// <summary>
/// Options for the API key scheme. A caller supplies either a set of accepted
/// <see cref="Keys"/> (matched in constant time) or a custom <see cref="Validator"/>
/// that maps a presented key to a principal, and optionally overrides the
/// <see cref="HeaderName"/> the key is read from. A registered IApiKeyResolver, such as
/// the one of AddTasselliApiKeys, answers for every scheme instead, and a scheme that also
/// sets Keys or a Validator stops the start. Key matching is synchronous on
/// purpose: the intended use is an in-memory secret compare on a hot path, not a
/// per-request network call. <see cref="AdmitAsync"/> adds an asynchronous check
/// after a key matches.
/// </summary>
public sealed class ApiKeyAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>The request header the presented key is read from. Defaults to <see cref="ApiKeyDefaults.HeaderName"/>.</summary>
    public string HeaderName { get; set; } = ApiKeyDefaults.HeaderName;

    /// <summary>Maximum accepted header length, bounding request-path hashing work.</summary>
    public int MaximumKeyLength { get; set; } = 512;

    /// <summary>
    /// The accepted keys. A presented key authenticates when it equals one of
    /// these (constant-time compare, see <see cref="ApiKeyMatcher"/>). Ignored
    /// when a <see cref="Validator"/> is set, and refused beside a registered
    /// IApiKeyResolver. The type is a read-only list so the options object does
    /// not expose a mutable collection.
    /// </summary>
    public IReadOnlyList<string> Keys { get; set; } = [];

    /// <summary>
    /// A custom validator that maps a presented key to the principal it
    /// authenticates as, or <c>null</c> to reject it. When set it replaces the
    /// built-in <see cref="Keys"/> match, so the caller owns the comparison and is
    /// responsible for making it constant-time when the key is a secret. Refused
    /// beside a registered IApiKeyResolver.
    /// </summary>
    public Func<string, ClaimsPrincipal?>? Validator { get; set; }

    /// <summary>
    /// Null by default. When set, runs after a key matches, with the request, the principal the key
    /// authenticates as and the request's cancellation token, and answers whether the request may go on,
    /// for a check of the current state of the client or the credential (revoked, suspended, plan changed).
    /// False or an exception fails authentication as an unknown key does, so the client learns nothing
    /// more. The snapshot resolver records usage when the key matches, before this check, so a refused key
    /// still updates its last-used time. It runs on every request with a matching key, before the rate
    /// limiter, so a refused client can drive what it reads at full request rate; cache what it reads.
    /// </summary>
    public Func<
        HttpContext,
        ClaimsPrincipal,
        CancellationToken,
        ValueTask<bool>
    >? AdmitAsync { get; set; }

    /// <summary>
    /// Null by default. Runs when and with what AdmitAsync does, and can also answer that the check could not be
    /// made, for a host whose own store can fail: the request is then not authenticated and its challenge answers
    /// 503 with Retry-After instead of 401, so a client retries instead of taking its key as revoked. An exception
    /// or a timeout means the same; only the cancellation of the request itself passes through. An unknown key
    /// never reaches it and keeps its 401. Setting AdmitAsync too fails options validation.
    /// </summary>
    public Func<
        HttpContext,
        ClaimsPrincipal,
        CancellationToken,
        ValueTask<ApiKeyAdmission>
    >? EvaluateAdmissionAsync { get; set; }

    public override void Validate()
    {
        base.Validate();
        ArgumentException.ThrowIfNullOrWhiteSpace(HeaderName);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaximumKeyLength, 1);
        if (AdmitAsync is not null && EvaluateAdmissionAsync is not null)
        {
            throw new InvalidOperationException(
                "Set either AdmitAsync or EvaluateAdmissionAsync for an API key scheme, not both."
            );
        }
    }
}
