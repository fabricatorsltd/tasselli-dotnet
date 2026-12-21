using System.Runtime.CompilerServices;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Storage;

namespace Tasselli.Authentication.EntityFrameworkCore;

// A compiled query belongs to the model it first ran with and refuses any
// other, and it keeps whether that context's strategy retries, which decides
// if the rows are buffered. One context type can meet several of both (a
// second provider, a schema per tenant), so there is one delegate for each.
internal sealed class CompiledQuery<TContext, TQuery>(Func<TQuery> compile)
    where TContext : DbContext
    where TQuery : Delegate
{
    private readonly ConditionalWeakTable<IModel, Pair> _models = [];

    public TQuery For(TContext context)
    {
        if (!_models.TryGetValue(context.Model, out Pair? pair))
        {
            pair = _models.GetValue(context.Model, _ =>
                new(compile(), compile())
            );
        }
        // A strategy already running decides first, as it does when EF compiles.
        bool retries = ExecutionStrategy.Current?.RetriesOnFailure
            ?? context.Database.CreateExecutionStrategy().RetriesOnFailure;
        return retries ? pair.Retrying : pair.Direct;
    }

    private sealed record Pair(TQuery Direct, TQuery Retrying);
}
