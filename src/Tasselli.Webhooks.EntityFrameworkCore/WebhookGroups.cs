using Microsoft.EntityFrameworkCore;

namespace Tasselli.Webhooks.EntityFrameworkCore;

// The claim with PerGroupInFlight: the turns go round the groups, where a
// scope without one is a group of its own, and inside a group round its
// scopes. A claim names a group by the first of its scopes, never by its text:
// only the database compares the texts, so its collation decides once which
// are equal, and a scope without a group cannot be mistaken for one.
internal sealed partial class WebhookWorker
{
    // The last scope served of each group, by the first scope of the group.
    private readonly Dictionary<string, string> _groupServed = [];

    // The rows in flight of the turns, each with the turn it counts for. A
    // group is found by the scope that named it, as in OpenMembers, so a scope
    // that joined since and would come first now hides none of its rows.
    internal static IQueryable<GroupFlight> GroupFlights(
        DbContext context,
        long now,
        string[] names
    )
    {
        DbSet<WebhookScopeGroupRecord> groups =
            context.Set<WebhookScopeGroupRecord>();
        return (
            from row in Flying(context, now)
            join member in groups on row.Scope equals member.Scope into found
            from member in found.DefaultIfEmpty()
            select new GroupFlight
            {
                Turn =
                    member == null
                        ? row.Scope
                        : groups
                            .Where(other =>
                                other.Group == member.Group
                                && names.Contains(other.Scope)
                            )
                            .Min(other => other.Scope)!,
                Scope = row.Scope,
                SubscriptionId = row.SubscriptionId,
            }
        ).Where(row => names.Contains(row.Turn));
    }

    // The groups with a row due, by their first scope: one read of it for each
    // group, not for each row.
    internal static IQueryable<string> DueGroups(DbContext context, long now)
    {
        DbSet<WebhookScopeGroupRecord> groups =
            context.Set<WebhookScopeGroupRecord>();
        IQueryable<string> due = Claimable(context, now)
            .Select(row => row.Scope);
        IQueryable<string> names = groups
            .Where(member => due.Contains(member.Scope))
            .Select(member => member.Group);
        return groups
            .Where(member => names.Contains(member.Group))
            .GroupBy(member => member.Group)
            .Select(members => members.Min(member => member.Scope)!);
    }

    // The groups, and the scopes without one, that have a row to take and room
    // for it, in the order of OpenScopes.
    internal IQueryable<Turn> OpenTurns(DbContext context, long now, int cap)
    {
        string served = _served;
        DbSet<WebhookScopeGroupRecord> groups =
            context.Set<WebhookScopeGroupRecord>();
        IQueryable<string> full = Flying(context, now)
            .Join(
                groups,
                row => row.Scope,
                member => member.Scope,
                (_, member) => member.Group
            )
            .GroupBy(name => name)
            .Where(rows => rows.Count() >= cap)
            .Select(rows => rows.Key);
        // One row for each turn first, so the first scope of a group is looked
        // up once and not for each of its scopes.
        var open = (
            from scope in ScopesWithRoom(context, now)
            join member in groups on scope equals member.Scope into found
            from member in found.DefaultIfEmpty()
            where member == null || !full.Contains(member.Group)
            select new
            {
                Alone = member == null ? scope : null,
                Group = member == null ? null : member.Group,
            }
        ).Distinct();
        return open.Select(turn => new Turn
            {
                Scope =
                    turn.Group == null
                        ? turn.Alone!
                        : groups
                            .Where(other => other.Group == turn.Group)
                            .Min(other => other.Scope)!,
                Grouped = turn.Group != null,
            })
            .Distinct()
            .OrderBy(turn => turn.Scope.CompareTo(served) > 0 ? 0 : 1)
            .ThenBy(turn => turn.Scope);
    }

    // The scopes with room of the groups named by their first scope. All of
    // them, and the order is made here: a limit for each group in the database
    // reads what is due once for each group, or needs a query SQLite lacks.
    internal IQueryable<Member> OpenMembers(
        DbContext context,
        long now,
        string[] names
    )
    {
        DbSet<WebhookScopeGroupRecord> groups =
            context.Set<WebhookScopeGroupRecord>();
        return from scope in ScopesWithRoom(context, now)
            join member in groups on scope equals member.Scope
            join first in groups on member.Group equals first.Group
            where names.Contains(first.Scope)
            select new Member { First = first.Scope, Scope = scope };
    }

    // The scopes of a group after the last one served, and then around.
    private IEnumerable<string> InTurn(string first, IEnumerable<string> scopes)
    {
        string served = _groupServed.GetValueOrDefault(first, "");
        return scopes
            .OrderBy(scope => string.CompareOrdinal(scope, served) > 0 ? 0 : 1)
            .ThenBy(scope => scope, StringComparer.Ordinal);
    }

    // Every row in flight of the turns, also of the scopes of a group that
    // have nothing due. Few: a turn that is open is under its cap.
    private static async Task<Flight[]> GroupFlightsAsync(
        DbContext context,
        long now,
        string[] names,
        CancellationToken cancellationToken
    )
    {
        GroupFlight[] rows = await GroupFlights(context, now, names)
            .ToArrayAsync(cancellationToken);
        return
        [
            .. rows.GroupBy(row => (row.Turn, row.Scope, row.SubscriptionId))
                .Select(group => new Flight(
                    group.Key.Turn,
                    group.Key.Scope,
                    group.Key.SubscriptionId,
                    group.Count()
                )),
        ];
    }

    // The turns with their scopes: a scope alone, or the next ones of a group.
    // One statement reads those of every group, and a claim then reads the rows
    // of the scopes it reaches, so a group costs what a scope does.
    private async Task<Line[]> OpenLinesAsync(
        DbContext context,
        long now,
        (Turn Turn, int InFlight)[] turns,
        CancellationToken cancellationToken
    )
    {
        int[] rooms =
        [
            .. turns.Select(item =>
                item.Turn.Grouped
                    ? Settings.PerGroupInFlight!.Value - item.InFlight
                    : int.MaxValue
            ),
        ];
        string[] groups =
        [
            .. turns
                .Where((item, place) => item.Turn.Grouped && rooms[place] > 0)
                .Select(item => item.Turn.Scope),
        ];
        ILookup<string, string> scopes = (
            groups.Length == 0
                ? []
                : await OpenMembers(context, now, groups)
                    .ToArrayAsync(cancellationToken)
        ).ToLookup(member => member.First, member => member.Scope);
        return
        [
            .. turns.Select(
                (item, place) =>
                    item.Turn.Grouped
                        ? new Line(
                            item.Turn.Scope,
                            InTurn(item.Turn.Scope, scopes[item.Turn.Scope]),
                            rooms[place]
                        )
                        : new Line(null, [item.Turn.Scope], rooms[place])
            ),
        ];
    }

    // The place reached in a group is kept only while the group has a row due,
    // with room for it or not.
    private async Task ForgetGroupsAsync(CancellationToken cancellationToken)
    {
        await using DbContext context = await OpenAsync(cancellationToken);
        string[] due = await DueGroups(context, Now())
            .ToArrayAsync(cancellationToken);
        foreach (string first in _groupServed.Keys.Except(due).ToArray())
        {
            _groupServed.Remove(first);
        }
    }

    internal sealed class GroupFlight
    {
        public required string Turn { get; init; }
        public required string Scope { get; init; }
        public required Guid SubscriptionId { get; init; }
    }

    // A scope of the group whose first scope is First.
    internal sealed class Member
    {
        public required string First { get; init; }
        public required string Scope { get; init; }
    }
}
