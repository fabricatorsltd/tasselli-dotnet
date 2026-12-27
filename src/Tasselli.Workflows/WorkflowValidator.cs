namespace Tasselli.Workflows;

// What the editor shows and what publishing asks. A definition with no problems can be published.
internal static class WorkflowValidator
{
    // The published states are those of the version in force, or, for the first version of a variant, those of the
    // workflow without variant: entities are in them. An empty list says that there are none. The roles are those the
    // host has now, none without IWorkflowRoles.
    public static WorkflowValidation Validate(
        string json,
        WorkflowCatalog catalog,
        IReadOnlyCollection<string> publishedStates,
        IReadOnlyList<WorkflowOption> roles
    )
    {
        var problems = new WorkflowProblemList();
        WorkflowDefinition? definition = WorkflowReader.ReadParts(
            json,
            problems
        );
        if (definition is null)
        {
            return new WorkflowValidation(null, problems.Items);
        }
        foreach (string state in publishedStates)
        {
            if (definition.State(state) is null)
            {
                problems.Add(
                    WorkflowProblems.RemovedState,
                    "$.states",
                    "The state '"
                        + state
                        + "' was published: retire it instead."
                );
            }
        }
        new WorkflowReferences(catalog, problems).Check(
            definition,
            roles.Select(role => role.Key).ToHashSet(StringComparer.Ordinal)
        );
        return new WorkflowValidation(
            problems.Count == 0 ? definition : null,
            problems.Items
        );
    }
}

// The definition is null when there are problems.
internal sealed record WorkflowValidation(
    WorkflowDefinition? Definition,
    IReadOnlyList<WorkflowProblem> Problems
);
