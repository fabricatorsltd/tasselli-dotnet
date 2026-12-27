using System.Text.Json;

namespace Tasselli.Workflows.EntityFrameworkCore;

// What the editor needs: to be written with the management routes.
internal sealed partial class EfWorkflowManagement
{
    private const string NotYet =
        "Drafts and publishing are not available yet: only SeedAsync and RemoveScopeAsync are.";

    public Task<IReadOnlyList<WorkflowKindInfo>> KindsAsync(
        string scope,
        string? variant,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<IReadOnlyList<WorkflowSummary>> ListAsync(
        string scope,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<WorkflowDetail> CreateAsync(
        string scope,
        string kind,
        string variant,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<WorkflowDetail> GetAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<WorkflowDetail> SaveDraftAsync(
        string scope,
        Guid id,
        int revision,
        JsonElement definition,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task DiscardDraftAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<WorkflowVersion> PublishAsync(
        string scope,
        Guid id,
        int revision,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<IReadOnlyList<WorkflowVersion>> VersionsAsync(
        string scope,
        Guid id,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);

    public Task<JsonElement> VersionAsync(
        string scope,
        Guid id,
        int number,
        CancellationToken cancellationToken
    ) => throw new NotSupportedException(NotYet);
}
