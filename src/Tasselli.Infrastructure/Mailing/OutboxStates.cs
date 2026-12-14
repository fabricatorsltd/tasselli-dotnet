using System.Linq.Expressions;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

// The stored state column holds three values that MailOutboxState does not
// name: 8, 9 and 10 are Pending, Leased and Submitting for a row whose
// envelope is version 2. A 0.34.0 node acts only on 0, 1 and 2, so it never
// claims, sweeps or resends such a row. Every comparison and every
// transition in the mail stores goes through this helper; a test fails on
// the three public values written anywhere else. 0.36.0 maintenance rewrites
// 8 to 0, 9 to 1 and 10 to 2, and the helper then drops them.
internal static class OutboxStates
{
    public const MailOutboxState Pending = MailOutboxState.Pending;
    public const MailOutboxState Leased = MailOutboxState.Leased;
    public const MailOutboxState Submitting = MailOutboxState.Submitting;
    public const MailOutboxState PendingWithAttachments = (MailOutboxState)8;
    public const MailOutboxState LeasedWithAttachments = (MailOutboxState)9;
    public const MailOutboxState SubmittingWithAttachments = (MailOutboxState)
        10;

    public static readonly MailOutboxState[] Queued =
    [
        Pending,
        MailOutboxState.UnknownOutcome,
        Leased,
        Submitting,
        PendingWithAttachments,
        LeasedWithAttachments,
        SubmittingWithAttachments,
    ];

    public static Expression<Func<MailOutboxRecord, bool>> IsPending { get; } =
        row => row.State == Pending || row.State == PendingWithAttachments;

    public static Expression<Func<MailOutboxRecord, bool>> IsLeased { get; } =
        row => row.State == Leased || row.State == LeasedWithAttachments;

    public static Expression<
        Func<MailOutboxRecord, bool>
    > IsSubmitting { get; } =
        row =>
            row.State == Submitting || row.State == SubmittingWithAttachments;

    // The state a claim gives a row, from Pending: 0 to 1 and 8 to 9.
    public static Expression<
        Func<MailOutboxRecord, MailOutboxState>
    > ToLeased { get; } =
        row =>
            row.State == PendingWithAttachments
                ? LeasedWithAttachments
                : Leased;

    // From Leased: 1 to 2 and 9 to 10.
    public static Expression<
        Func<MailOutboxRecord, MailOutboxState>
    > ToSubmitting { get; } =
        row =>
            row.State == LeasedWithAttachments
                ? SubmittingWithAttachments
                : Submitting;

    // From any of the six: 0, 1 and 2 to 0, and 8, 9 and 10 to 8.
    public static Expression<
        Func<MailOutboxRecord, MailOutboxState>
    > ToPending { get; } =
        row =>
            row.State == PendingWithAttachments
            || row.State == LeasedWithAttachments
            || row.State == SubmittingWithAttachments
                ? PendingWithAttachments
                : Pending;

    // The row matches the state as MailOutboxState names it.
    public static Expression<Func<MailOutboxRecord, bool>> Is(
        MailOutboxState state
    )
    {
        MailOutboxState value = Public(state);
        return value switch
        {
            Pending => IsPending,
            Leased => IsLeased,
            Submitting => IsSubmitting,
            _ => row => row.State == value,
        };
    }

    public static MailOutboxState Public(MailOutboxState state) =>
        state switch
        {
            PendingWithAttachments => Pending,
            LeasedWithAttachments => Leased,
            SubmittingWithAttachments => Submitting,
            _ => state,
        };

    public static MailOutboxState NewState(bool withAttachments) =>
        withAttachments ? PendingWithAttachments : Pending;

    public static bool IsPrivate(MailOutboxState state) =>
        state
            is PendingWithAttachments
                or LeasedWithAttachments
                or SubmittingWithAttachments;

    public static Expression<Func<MailOutboxRecord, bool>> And(
        this Expression<Func<MailOutboxRecord, bool>> left,
        Expression<Func<MailOutboxRecord, bool>> right
    ) => Combine(left, right, Expression.AndAlso);

    public static Expression<Func<MailOutboxRecord, bool>> Or(
        this Expression<Func<MailOutboxRecord, bool>> left,
        Expression<Func<MailOutboxRecord, bool>> right
    ) => Combine(left, right, Expression.OrElse);

    private static Expression<Func<MailOutboxRecord, bool>> Combine(
        Expression<Func<MailOutboxRecord, bool>> left,
        Expression<Func<MailOutboxRecord, bool>> right,
        Func<Expression, Expression, BinaryExpression> join
    )
    {
        ParameterExpression row = left.Parameters[0];
        Expression other = new Replacer(right.Parameters[0], row).Visit(
            right.Body
        );
        return Expression.Lambda<Func<MailOutboxRecord, bool>>(
            join(left.Body, other),
            row
        );
    }

    private sealed class Replacer(
        ParameterExpression from,
        ParameterExpression to
    ) : ExpressionVisitor
    {
        protected override Expression VisitParameter(
            ParameterExpression node
        ) => node == from ? to : node;
    }
}
