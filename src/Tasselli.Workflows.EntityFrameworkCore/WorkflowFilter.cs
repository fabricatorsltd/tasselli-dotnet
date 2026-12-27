using System.Linq.Expressions;
using System.Reflection;

namespace Tasselli.Workflows.EntityFrameworkCore;

// The condition on variant and state that finds the entities in some states of the workflows of a scope. The lists
// are members of an object, so that EF Core sends them as parameters and keeps one plan for every scope.
internal static class WorkflowFilter
{
    private static readonly MethodInfo Contains =
        typeof(List<string>).GetMethod(nameof(List<>.Contains))!;

    public static Expression<Func<TEntity, bool>> Build<TEntity>(
        WorkflowKind kind,
        IReadOnlyList<WorkflowInForce> workflows,
        Func<WorkflowState, bool> states
    )
    {
        ParameterExpression entity = Expression.Parameter(
            typeof(TEntity),
            "entity"
        );
        Expression state = Expression.Property(entity, kind.State);
        Expression? filter = null;
        if (kind.Variant is not { } property)
        {
            foreach (
                WorkflowInForce workflow in workflows.Where(item =>
                    item.Variant.Length == 0
                )
            )
            {
                filter = In(state, Select(workflow, states));
            }
        }
        else
        {
            Expression variant = Expression.Property(entity, property);
            List<string> own =
            [
                .. workflows
                    .Select(workflow => workflow.Variant)
                    .Where(name => name.Length > 0),
            ];
            // The variants whose workflows chose the same states share one condition.
            foreach (
                IGrouping<string, WorkflowInForce> same in workflows.GroupBy(
                    workflow =>
                        (workflow.Variant.Length == 0 ? "*" : "")
                        + string.Join(' ', Select(workflow, states))
                )
            )
            {
                Expression which = same.Key.StartsWith('*')
                    ? Others(variant, own)
                    : In(
                        variant,
                        [.. same.Select(workflow => workflow.Variant)]
                    );
                Expression part = Expression.AndAlso(
                    which,
                    In(state, Select(same.First(), states))
                );
                filter = filter is null
                    ? part
                    : Expression.OrElse(filter, part);
            }
        }
        return Expression.Lambda<Func<TEntity, bool>>(
            filter ?? Expression.Constant(false),
            entity
        );
    }

    private static List<string> Select(
        WorkflowInForce workflow,
        Func<WorkflowState, bool> states
    ) =>
        [
            .. workflow
                .Definition.States.Where(state => states(state.ToState(null)))
                .Select(state => state.Key),
        ];

    // The workflow without variant holds the entities whose variant has none of its own, or is null: said
    // apart, for a host that compares nulls as the database does.
    private static Expression Others(Expression variant, List<string> own) =>
        own.Count == 0
            ? Expression.Constant(true)
            : Expression.OrElse(
                Expression.Equal(
                    variant,
                    Expression.Constant(null, typeof(string))
                ),
                Expression.Not(In(variant, own))
            );

    private static MethodCallExpression In(
        Expression value,
        List<string> keys
    ) =>
        Expression.Call(
            Expression.Property(
                Expression.Constant(new Keys(keys)),
                nameof(Keys.Values)
            ),
            Contains,
            value
        );

    private sealed record Keys(List<string> Values);
}
