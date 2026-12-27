using System.Text.Json;

namespace Tasselli.Workflows;

/// <summary>
/// The workflows of a scope, for an editor, a seed or a script. It does no
/// authorization: the routes ask IWorkflowAccess, other code decides by itself.
/// A failure is a WorkflowException.
/// </summary>
public interface IWorkflowManagement
{
    /// <summary>The keys of the kinds the code declares, in its order.</summary>
    IReadOnlyList<string> Kinds { get; }

    /// <summary>What the editor can offer for a kind; the custom fields are those of the variant, which a kind without variants ignores.</summary>
    Task<WorkflowKindInfo> KindAsync(
        string scope,
        string kind,
        string? variant,
        CancellationToken cancellationToken
    );

    /// <summary>The workflows of the scope, by kind and variant.</summary>
    Task<IReadOnlyList<WorkflowSummary>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    );

    /// <summary>A workflow without its definitions, or null when the scope has none with this id. It asks the host for nothing.</summary>
    Task<WorkflowSummary?> FindAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Creates a workflow for a variant, with a draft that is a copy of the
    /// version in force of the workflow without variant. Until it is published
    /// that one still decides. When the variant already has a workflow, returns
    /// it unchanged.
    /// </summary>
    Task<WorkflowDetail> CreateAsync(
        string scope,
        string kind,
        string variant,
        CancellationToken cancellationToken
    );

    /// <summary>The current version and the draft, with the problems of each.</summary>
    Task<WorkflowDetail> GetAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Saves the draft, also with problems. Workflows.DraftChanged when the
    /// revision is not the one read. Workflows.Invalid, with nothing saved, for
    /// what is no JSON object, is larger than WorkflowLimits.MaximumBytes, goes
    /// deeper than 32 levels or has a text that is no valid Unicode.
    /// </summary>
    Task<WorkflowDetail> SaveDraftAsync(
        string scope,
        Guid id,
        int revision,
        JsonElement definition,
        CancellationToken cancellationToken
    );

    /// <summary>Throws the draft away, and with it a workflow that was never published. Workflows.DraftChanged when the revision is not the one read.</summary>
    Task DiscardDraftAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    );

    /// <summary>Validates and publishes the draft with this revision, the one the person looked at. Workflows.Invalid lists its problems. With the audit trail registered, an entry has both version numbers, and needs an actor.</summary>
    Task<WorkflowVersion> PublishAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    );

    /// <summary>The published versions, the newest first.</summary>
    Task<IReadOnlyList<WorkflowVersion>> VersionsAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    );

    /// <summary>The definition of a published version.</summary>
    Task<JsonElement> VersionAsync(
        string scope,
        Guid id,
        int number,
        CancellationToken cancellationToken
    );

    /// <summary>
    /// Publishes version 1 when no version is published yet, and otherwise
    /// does nothing, also when two nodes call it at once. The draft of a
    /// variant that was never published stays. With the audit trail registered
    /// a publication needs an actor: a job opens IAuditScope.RunAs.
    /// </summary>
    /// <returns>Whether this call published it.</returns>
    Task<bool> SeedAsync(
        string scope,
        string kind,
        string? variant,
        JsonElement definition,
        CancellationToken cancellationToken
    );

    /// <summary>Deletes the workflows of a tenant that leaves. With the audit trail registered each one has an entry, which needs an actor.</summary>
    Task RemoveScopeAsync(string scope, CancellationToken cancellationToken);
}

/// <summary>A workflow in a list.</summary>
/// <param name="Id">The id.</param>
/// <param name="Kind">The kind.</param>
public sealed record WorkflowSummary(Guid Id, string Kind)
{
    /// <summary>The variant, or null for the workflow of all the others.</summary>
    public string? Variant { get; init; }

    /// <summary>The version in force, or null when none was published.</summary>
    public WorkflowVersion? Version { get; init; }

    /// <summary>The revision of the draft; a write names the one it read.</summary>
    public int Revision { get; init; }

    /// <summary>Whether there is a draft.</summary>
    public bool HasDraft { get; init; }
}

/// <summary>A published version.</summary>
/// <param name="Number">The number, from 1.</param>
/// <param name="At">When it was published.</param>
public sealed record WorkflowVersion(int Number, DateTimeOffset At);

/// <summary>A workflow with what is in force and what is being drawn.</summary>
/// <param name="Summary">The workflow.</param>
public sealed record WorkflowDetail(WorkflowSummary Summary)
{
    /// <summary>The version in force, or null.</summary>
    public WorkflowContent? Current { get; init; }

    /// <summary>The draft, or null.</summary>
    public WorkflowContent? Draft { get; init; }
}

/// <summary>A definition and its problems.</summary>
/// <param name="Definition">The JSON.</param>
/// <param name="Problems">What is wrong with it now; for the version in force, what the application no longer has.</param>
public sealed record WorkflowContent(
    JsonElement Definition,
    IReadOnlyList<WorkflowProblem> Problems
);
