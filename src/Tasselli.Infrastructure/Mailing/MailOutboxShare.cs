using System.Linq.Expressions;
using Tasselli.Application.Mailing;

namespace Tasselli.Infrastructure.Mailing;

// The places of a batch that one lane, or the items of no lane, fills first.
// Rows is null when there are no lanes. Only the database decides which rows a
// lane has, and the last share is the exact complement of the others, so no
// collation can leave a row out of every share.
internal sealed record MailOutboxShare(
    Expression<Func<MailOutboxRecord, bool>>? Rows,
    int Places
)
{
    private static readonly ParameterExpression Row = Expression.Parameter(
        typeof(MailOutboxRecord),
        "row"
    );

    private static readonly Expression<Func<MailOutboxRecord, string>> AppId =
        Column(nameof(MailOutboxRecord.AppId));

    private static readonly Expression<
        Func<MailOutboxRecord, string>
    > TemplateKey = Column(nameof(MailOutboxRecord.TemplateKey));

    public static MailOutboxShare[] Of(MailOutboxOptions options)
    {
        if (options.Lanes.Count == 0)
        {
            return [new(null, options.BatchSize)];
        }
        Expression[] lanes = [.. options.Lanes.Select(Members)];
        return
        [
            .. options.Lanes.Select(
                (lane, index) =>
                    new MailOutboxShare(Where(lanes[index]), lane.Reserved)
            ),
            new(
                Where(Expression.Not(lanes.Aggregate(Expression.OrElse))),
                options.BatchSize - options.Lanes.Sum(lane => lane.Reserved)
            ),
        ];
    }

    private static Expression Members(MailOutboxLane lane)
    {
        Expression? apps =
            lane.AppIds.Count == 0
                ? null
                : MailStoreParts.In(AppId, lane.AppIds).Body;
        Expression? templates =
            lane.TemplateKeys.Count == 0
                ? null
                : MailStoreParts.In(TemplateKey, lane.TemplateKeys).Body;
        return apps is null ? templates!
            : templates is null ? apps
            : Expression.OrElse(apps, templates);
    }

    private static Expression<Func<MailOutboxRecord, bool>> Where(
        Expression body
    ) => Expression.Lambda<Func<MailOutboxRecord, bool>>(body, Row);

    private static Expression<Func<MailOutboxRecord, string>> Column(
        string name
    ) =>
        Expression.Lambda<Func<MailOutboxRecord, string>>(
            Expression.Property(Row, name),
            Row
        );
}
