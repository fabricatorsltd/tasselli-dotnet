using Tasselli.Kernel.Common;

namespace Tasselli.Workflows;

/// <summary>Error codes of the workflow packages.</summary>
public static class WorkflowErrors
{
    /// <summary>The actor may not make the transition, or it does not exist: the same answer. 403.</summary>
    public const string NotAllowed = "Workflows.NotAllowed";

    /// <summary>The transition does not start from the current state, or leads to a retired one. 409.</summary>
    public const string OtherState = "Workflows.OtherState";

    /// <summary>A condition is not met; the description is the message of the administrator. 409.</summary>
    public const string ConditionNotMet = "Workflows.ConditionNotMet";

    /// <summary>The reason to pass the conditions is longer than WorkflowLimits.MaximumReasonLength. Only someone who may pass them gets it. 422.</summary>
    public const string ReasonTooLong = "Workflows.ReasonTooLong";

    /// <summary>Another request changed the entity first, or the workflow that IWorkflowWriter seeds. 409.</summary>
    public const string Changed = "Workflows.Changed";

    /// <summary>The definition names something the application no longer has, or the audit trail does not keep the reason of a move. 409.</summary>
    public const string Broken = "Workflows.Broken";

    /// <summary>No workflow is published for the kind in this scope. 409.</summary>
    public const string NotConfigured = "Workflows.NotConfigured";

    /// <summary>The draft has another revision. 409.</summary>
    public const string DraftChanged = "Workflows.DraftChanged";

    /// <summary>The definition has problems, listed. 422.</summary>
    public const string Invalid = "Workflows.Invalid";

    /// <summary>The request cannot be read, or names a variant the kind does not offer. 400.</summary>
    public const string InvalidRequest = "Workflows.InvalidRequest";

    /// <summary>One of WorkflowLimits. 409.</summary>
    public const string LimitReached = "Workflows.LimitReached";

    /// <summary>No access, or no such workflow. 404.</summary>
    public const string NotFound = "Workflows.NotFound";

    /// <summary>The context is not the database the scope routes to: a programming error, a 500.</summary>
    public const string WrongStore = "Workflows.WrongStore";
}

/// <summary>A workflow error with a stable code. UseTasselliExceptionHandler answers it with the status that WorkflowErrors names.</summary>
public sealed class WorkflowException : Exception, IClientErrorException
{
    private readonly string? _description;

    /// <summary>The code, one of WorkflowErrors.</summary>
    public string Code { get; }

    /// <summary>The problems of the definition, with Workflows.Invalid.</summary>
    public IReadOnlyList<WorkflowProblem> Problems { get; } = [];

    /// <summary>
    /// With Workflows.ConditionNotMet from MoveAsync, what is not met: each
    /// such entry of an all group, and an any group as a whole. ClientError
    /// leaves it out, because the name of a field can tell a person something
    /// they may not see: the host chooses what to show.
    /// </summary>
    public IReadOnlyList<WorkflowUnmetCondition> UnmetConditions { get; } = [];

    /// <summary>The error the routes answer; null for WrongStore.</summary>
    public Error? ClientError =>
        Code switch
        {
            WorkflowErrors.NotAllowed => Error.Forbidden(
                Code,
                "The transition is not allowed."
            ),
            WorkflowErrors.OtherState => Error.Conflict(
                Code,
                "The transition does not start from the current state."
            ),
            WorkflowErrors.ConditionNotMet => Error.Conflict(
                Code,
                _description ?? "A condition of the transition is not met."
            ),
            WorkflowErrors.ReasonTooLong => Error.Validation(
                Code,
                $"The reason has more than {WorkflowLimits.MaximumReasonLength} characters."
            ),
            WorkflowErrors.Changed => Error.Conflict(
                Code,
                "Another request changed the entity; read it again."
            ),
            WorkflowErrors.Broken => Error.Conflict(
                Code,
                _description
                    ?? "The workflow names something the application no longer has."
            ),
            WorkflowErrors.NotConfigured => Error.Conflict(
                Code,
                "No workflow is published."
            ),
            WorkflowErrors.DraftChanged => Error.Conflict(
                Code,
                "The draft changed; read it again."
            ),
            WorkflowErrors.Invalid => new ValidationError(
                Code,
                "The workflow has problems.",
                [
                    .. Problems.Select(problem => new FieldValidationError(
                        problem.Code,
                        problem.Description,
                        problem.Path,
                        problem.Max
                    )),
                ]
            ),
            WorkflowErrors.InvalidRequest => Error.Failure(
                Code,
                "The request is not valid."
            ),
            WorkflowErrors.LimitReached => Error.Conflict(
                Code,
                "A limit was reached."
            ),
            WorkflowErrors.NotFound => Error.NotFound(
                Code,
                "The workflow was not found."
            ),
            _ => null,
        };

    /// <summary>Creates the exception for a code of WorkflowErrors.</summary>
    /// <param name="code">The code.</param>
    public WorkflowException(string code)
        : base("Workflow error " + code + ".") => Code = code;

    /// <summary>Creates a Workflows.Invalid.</summary>
    /// <param name="problems">The problems of the definition.</param>
    public WorkflowException(IReadOnlyList<WorkflowProblem> problems)
        : this(WorkflowErrors.Invalid)
    {
        ArgumentNullException.ThrowIfNull(problems);
        Problems = problems;
    }

    // The description reaches the caller: the message of the administrator, or the name of what is missing. Never a
    // value of the entity.
    internal WorkflowException(string code, string? description)
        : this(code) => _description = description;

    internal WorkflowException(
        string? description,
        IReadOnlyList<WorkflowUnmetCondition> unmet
    )
        : this(WorkflowErrors.ConditionNotMet, description) =>
        UnmetConditions = unmet;
}

/// <summary>A condition, or an any group, that is not met. It never has a value.</summary>
/// <param name="Path">The JSON path in the version in force, such as "$.transitions[0].when.all[1]".</param>
/// <param name="Field">The key of the field; null for an any group.</param>
/// <param name="Operator">The operator as the definition writes it, such as "not-empty"; null for an any group.</param>
public sealed record WorkflowUnmetCondition(
    string Path,
    string? Field,
    string? Operator
);
