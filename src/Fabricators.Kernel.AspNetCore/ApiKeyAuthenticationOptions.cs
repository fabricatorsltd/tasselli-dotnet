using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;

namespace Fabricators.Kernel.AspNetCore;

/// <summary>
/// Options for the API key scheme. A caller supplies either a set of accepted
/// <see cref="Keys"/> (matched in constant time) or a custom <see cref="Validator"/>
/// that maps a presented key to a principal, and optionally overrides the
/// <see cref="HeaderName"/> the key is read from. Validation is synchronous on
/// purpose: the intended use is an in-memory secret compare on a hot path, not a
/// per-request network call.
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
    /// when a <see cref="Validator"/> is set. The type is a read-only list so the
    /// options object does not expose a mutable collection.
    /// </summary>
    public IReadOnlyList<string> Keys { get; set; } = [];

    /// <summary>
    /// A custom validator that maps a presented key to the principal it
    /// authenticates as, or <c>null</c> to reject it. When set it replaces the
    /// built-in <see cref="Keys"/> match, so the caller owns the comparison and is
    /// responsible for making it constant-time when the key is a secret.
    /// </summary>
    public Func<string, ClaimsPrincipal?>? Validator { get; set; }

    public override void Validate()
    {
        base.Validate();
        ArgumentException.ThrowIfNullOrWhiteSpace(HeaderName);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaximumKeyLength, 1);
    }
}
