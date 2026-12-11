using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Authentication.ActionConfirmation;

namespace Tasselli.Authentication.AspNetCore;

/// <summary>What the person types to confirm an action.</summary>
public enum ActionPhrase
{
    /// <summary>Nothing to type: the person only acknowledges the action.</summary>
    None = 0,

    /// <summary>The display name of the single target.</summary>
    DisplayName = 1,

    /// <summary>The phrase the resolver returns in ActionState.Phrase.</summary>
    Custom = 2,
}

/// <summary>Resolves the current state of the targets of an action; null means not found or not allowed.</summary>
public delegate ValueTask<ActionState?> ActionResolver(
    ActionResolutionContext context,
    ActionRequest request,
    CancellationToken cancellationToken
);

/// <summary>How one endpoint confirms its action. Describe and Resolve are required.</summary>
public sealed class ActionConfirmationPolicy
{
    /// <summary>What the person types; None asks for an acknowledgement only.</summary>
    public ActionPhrase Phrase { get; set; }

    /// <summary>Whether the typed phrase is compared with its case; false by default.</summary>
    public bool PhraseCaseSensitive { get; set; }

    /// <summary>The fresh authentication the action needs; null asks for none. It folds with RequireTasselliAssurance entries and the host step-up policy, and its age is at most StepUpMaximumAge.</summary>
    public AssuranceRequirement? Assurance { get; set; }

    /// <summary>Whether a current elevation window may stand in for a fresh authentication; false by default.</summary>
    public bool AllowElevation { get; set; }

    /// <summary>Whether the request must carry an operation key; false by default.</summary>
    public bool RequireOperationKey { get; set; }

    /// <summary>Names the targets and payload of the request from its bound arguments. Required, and it must not do I/O.</summary>
    public Func<ActionResolutionContext, ActionRequest>? Describe { get; set; }

    /// <summary>Reads the current state of the targets. Required.</summary>
    public ActionResolver? Resolve { get; set; }

    internal ActionConfirmationPolicy Clone() =>
        (ActionConfirmationPolicy)MemberwiseClone();
}

/// <summary>What Describe and Resolve see of the request.</summary>
public sealed class ActionResolutionContext
{
    /// <summary>The request.</summary>
    public HttpContext Http { get; }

    /// <summary>The authenticated Tasselli session principal.</summary>
    public ClaimsPrincipal User { get; }

    /// <summary>The request services.</summary>
    public IServiceProvider Services => Http.RequestServices;

    /// <summary>True when the consume calls Resolve inside the handler's transaction.</summary>
    public bool InTransaction { get; }

    // The bound handler arguments the filter kept.
    internal IReadOnlyList<object?> Arguments { get; }

    // Only the filter and the consume create it, from the arguments the
    // filter kept.
    internal ActionResolutionContext(
        HttpContext http,
        ClaimsPrincipal user,
        IReadOnlyList<object?> arguments,
        bool inTransaction
    )
    {
        ArgumentNullException.ThrowIfNull(http);
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(arguments);
        Http = http;
        User = user;
        Arguments = arguments;
        InTransaction = inTransaction;
    }

    /// <summary>The bound handler argument at index, in the order of the handler's parameters.</summary>
    public T Argument<T>(int index)
    {
        if (index < 0 || index >= Arguments.Count)
        {
            throw new ArgumentOutOfRangeException(nameof(index));
        }
        object? value = Arguments[index];
        if (value is T typed)
        {
            return typed;
        }
        return value is null && default(T) is null
            ? default!
            : throw new InvalidCastException(
                $"Handler argument {index} is not a {typeof(T).Name}."
            );
    }
}

/// <summary>
/// Endpoint metadata added by RequireTasselliActionConfirmation: the action
/// name and a copy of its policy.
/// </summary>
public sealed class TasselliActionConfirmationMetadata
{
    /// <summary>The action name, 1 to 64 of [a-z0-9.-], unique per host.</summary>
    public string Action { get; }

    /// <summary>The policy the endpoint declared, as a new copy on every read: changing it does not change what the filter enforces.</summary>
    public ActionConfirmationPolicy Policy => Enforced.Clone();

    // The copy the convention took; only the filter and the start checks
    // read it, so nothing outside the assembly can change it after start.
    internal ActionConfirmationPolicy Enforced { get; }

    // Only the convention creates it, so the metadata never appears without
    // the filter that enforces it.
    internal TasselliActionConfirmationMetadata(
        string action,
        ActionConfirmationPolicy policy
    )
    {
        Action = action;
        Enforced = policy;
    }
}
