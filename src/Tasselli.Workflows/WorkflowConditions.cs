using Tasselli.Application.Security.StrongAuthentication;
using Tasselli.Kernel.Security.Authorization;

namespace Tasselli.Workflows;

// The time of a move and the time zone of its kind, for days and texts.
internal readonly record struct WorkflowMoment(
    DateTimeOffset Now,
    TimeZoneInfo Zone
)
{
    public DateOnly Today =>
        DateOnly.FromDateTime(TimeZoneInfo.ConvertTime(Now, Zone).DateTime);
}

// The actor as rules on persons see it.
internal sealed class WorkflowActor
{
    private readonly Guid? _userId;

    public PermissionActor Actor { get; }

    // The person in the form of a notification, or null.
    public AuthenticationSubject? Person =>
        _userId is { } id ? new(Actor.Authority, id) : null;

    public WorkflowActor(PermissionActor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        Actor = actor;
        _userId =
            actor.Kind == PermissionActorKind.Human
            && Guid.TryParse(actor.Subject, out Guid id)
            && id != Guid.Empty
                ? id
                : null;
    }

    // Null when the two cannot be compared: a human whose subject is no user id. A workload is never a person.
    public bool? IsOneOf(IReadOnlyList<AuthenticationSubject> people)
    {
        if (Actor.Kind == PermissionActorKind.Workload)
        {
            return false;
        }
        if (_userId is not { } id)
        {
            return null;
        }
        for (int index = 0; index < people.Count; index++)
        {
            if (
                people[index].UserId == id
                && people[index].Authority == Actor.Authority
            )
            {
                return true;
            }
        }
        return false;
    }
}

// Conditions on values that were read before. Whether the fields, operators and options still exist was checked too.
internal static class WorkflowConditions
{
    // The characters of a value that Contains looks at.
    public const int SearchedLength = 4000;

    public static bool Met(
        WorkflowRule? rule,
        WorkflowValues values,
        WorkflowActor actor,
        in WorkflowMoment moment
    )
    {
        switch (rule)
        {
            case null:
                return true;
            case WorkflowCondition condition:
                return Met(condition, values, actor, moment);
            case WorkflowGroup group:
                for (int index = 0; index < group.Rules.Count; index++)
                {
                    if (
                        Met(group.Rules[index], values, actor, moment)
                        != group.All
                    )
                    {
                        return !group.All;
                    }
                }
                return group.All;
            default:
                throw new InvalidOperationException("Unknown workflow rule.");
        }
    }

    // What a person has to change, for rules that are not met: every such entry of all, and any as a whole, because
    // each of its entries would do. Fields and operators, never a value.
    public static IReadOnlyList<WorkflowUnmetCondition> Unmet(
        WorkflowRule? rule,
        WorkflowValues values,
        WorkflowActor actor,
        in WorkflowMoment moment
    )
    {
        var unmet = new List<WorkflowUnmetCondition>();
        AddUnmet(rule, values, actor, moment, unmet);
        return unmet;
    }

    // Whether every rule on a person could compare the actor, also one whose group is decided by another entry. An empty
    // field has nobody to compare.
    public static bool Comparable(
        WorkflowRule? rule,
        WorkflowValues values,
        WorkflowActor actor
    ) =>
        rule switch
        {
            WorkflowGroup group => group.Rules.All(item =>
                Comparable(item, values, actor)
            ),
            WorkflowCondition
            {
                Operator: WorkflowOperator.Actor or WorkflowOperator.NotActor
            } condition => values.Loaded(condition.Field) is { IsEmpty: true }
                || actor.IsOneOf(values.Loaded(condition.Field).AsPeople)
                    is not null,
            _ => true,
        };

    private static void AddUnmet(
        WorkflowRule? rule,
        WorkflowValues values,
        WorkflowActor actor,
        in WorkflowMoment moment,
        List<WorkflowUnmetCondition> unmet
    )
    {
        if (rule is WorkflowGroup { All: true } group)
        {
            foreach (WorkflowRule item in group.Rules)
            {
                AddUnmet(item, values, actor, moment, unmet);
            }
        }
        else if (!Met(rule, values, actor, moment))
        {
            unmet.Add(
                rule switch
                {
                    WorkflowCondition condition => new(
                        condition.Path,
                        condition.Field,
                        WorkflowOperators.Name(condition.Operator)
                    ),
                    WorkflowGroup any => new(any.Path, null, null),
                    _ => throw new InvalidOperationException(
                        "Unknown workflow rule."
                    ),
                }
            );
        }
    }

    // An empty value fails every operator but Empty, also the negative ones.
    private static bool Met(
        WorkflowCondition condition,
        WorkflowValues values,
        WorkflowActor actor,
        in WorkflowMoment moment
    )
    {
        WorkflowOperator operation = condition.Operator;
        WorkflowValue value = operation
            is WorkflowOperator.Actor
                or WorkflowOperator.NotActor
            ? values.Loaded(condition.Field)
            : values.Current(condition.Field);
        if (operation is WorkflowOperator.Empty or WorkflowOperator.NotEmpty)
        {
            return value.IsEmpty == (operation == WorkflowOperator.Empty);
        }
        if (value.IsEmpty)
        {
            return false;
        }
        WorkflowOperand operand = condition.Operand;
        return value.Type switch
        {
            WorkflowFieldType.Text => Text(
                value.AsText,
                operation,
                operand.Text!
            ),
            WorkflowFieldType.Number => Number(
                value.AsNumber,
                operation,
                operand.Number!.Value
            ),
            WorkflowFieldType.YesNo => value.AsYes
                == (operation == WorkflowOperator.Yes),
            WorkflowFieldType.Date => Date(
                value.AsDate,
                operation,
                operand,
                moment
            ),
            WorkflowFieldType.Instant => Instant(
                value.AsInstant,
                operation,
                operand,
                moment
            ),
            WorkflowFieldType.Choice => operand
                .KeySet(value)
                .Contains(value.AsText)
                == (operation == WorkflowOperator.OneOf),
            WorkflowFieldType.Choices => Choices(
                value.AsKeys,
                operation,
                operand.KeySet(value)
            ),
            WorkflowFieldType.Person => actor.IsOneOf(value.AsPeople)
                == (operation == WorkflowOperator.Actor),
            _ => false,
        };
    }

    private static bool Text(
        string value,
        WorkflowOperator operation,
        string wanted
    ) =>
        operation switch
        {
            WorkflowOperator.Equal => value.Equals(
                wanted,
                StringComparison.OrdinalIgnoreCase
            ),
            WorkflowOperator.NotEqual => !value.Equals(
                wanted,
                StringComparison.OrdinalIgnoreCase
            ),
            // Its cost grows with both texts, and a page asks every condition.
            WorkflowOperator.Contains => value
                .AsSpan(0, Math.Min(value.Length, SearchedLength))
                .Contains(wanted, StringComparison.OrdinalIgnoreCase),
            WorkflowOperator.StartsWith => value.StartsWith(
                wanted,
                StringComparison.OrdinalIgnoreCase
            ),
            _ => false,
        };

    private static bool Number(
        decimal value,
        WorkflowOperator operation,
        decimal wanted
    ) =>
        operation switch
        {
            WorkflowOperator.Equal => value == wanted,
            WorkflowOperator.NotEqual => value != wanted,
            WorkflowOperator.Less => value < wanted,
            WorkflowOperator.AtMost => value <= wanted,
            WorkflowOperator.More => value > wanted,
            WorkflowOperator.AtLeast => value >= wanted,
            _ => false,
        };

    // Within looks both ways: due within three days, and answered within three days.
    private static bool Date(
        DateOnly value,
        WorkflowOperator operation,
        WorkflowOperand wanted,
        in WorkflowMoment moment
    ) =>
        operation switch
        {
            WorkflowOperator.Before => value < wanted.Date!.Value,
            WorkflowOperator.After => value > wanted.Date!.Value,
            WorkflowOperator.On => value == wanted.Date!.Value,
            WorkflowOperator.OlderThan => moment.Today.DayNumber
                - value.DayNumber
                > wanted.Days!.Value,
            WorkflowOperator.Within => Math.Abs(
                moment.Today.DayNumber - value.DayNumber
            ) <= wanted.Days!.Value,
            _ => false,
        };

    private static bool Instant(
        DateTimeOffset value,
        WorkflowOperator operation,
        WorkflowOperand wanted,
        in WorkflowMoment moment
    ) =>
        operation switch
        {
            WorkflowOperator.Before => value < wanted.Instant!.Value,
            WorkflowOperator.After => value > wanted.Instant!.Value,
            WorkflowOperator.OlderThan => moment.Now - value
                > wanted.Duration!.Value,
            WorkflowOperator.Within => (moment.Now - value).Duration()
                <= wanted.Duration!.Value,
            _ => false,
        };

    private static bool Choices(
        IReadOnlyList<string> value,
        WorkflowOperator operation,
        HashSet<string> wanted
    ) =>
        operation switch
        {
            WorkflowOperator.AnyOf => wanted.Overlaps(value),
            WorkflowOperator.AllOf => wanted.IsSubsetOf(
                value.ToHashSet(WorkflowOptionKeys.Comparer)
            ),
            WorkflowOperator.NoneOf => !wanted.Overlaps(value),
            _ => false,
        };
}
