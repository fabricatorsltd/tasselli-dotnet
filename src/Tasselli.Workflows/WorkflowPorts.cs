using System.Security.Claims;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows;

/// <summary>The roles and teams of the host, for who may make a transition and who is told.</summary>
public interface IWorkflowRoles
{
    /// <summary>The roles and teams the editor offers. A key is also the group key of a notification.</summary>
    Task<IReadOnlyList<WorkflowOption>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>Whether the actor has the role now. The entity is given, so that a role can be one of its project.</summary>
    Task<bool> HasAsync(
        string scope,
        PermissionActor actor,
        string role,
        PermissionResource entity,
        CancellationToken cancellationToken
    );
}

/// <summary>The variants of a kind, such as the types of a ticket.</summary>
public interface IWorkflowVariants
{
    /// <summary>The variants for which the editor offers a workflow of their own.</summary>
    Task<IReadOnlyList<WorkflowOption>> ListAsync(
        string kind,
        string scope,
        CancellationToken cancellationToken
    );
}

/// <summary>Who may draw. Whoever may, decides who can change the state of every entity of the kind in the scope.</summary>
public interface IWorkflowAccess
{
    /// <summary>Whether the caller may read and change the workflows of the kind in the scope.</summary>
    ValueTask<bool> CanManageAsync(
        ClaimsPrincipal caller,
        string scope,
        string kind,
        CancellationToken cancellationToken
    );
}
