using System.Collections;
using Scriban;
using Scriban.Functions;
using Scriban.Parsing;
using Scriban.Runtime;

namespace Tasselli.Templating.Scriban;

// array.sort compares texts by culture, which can take minutes in one call on
// long ones. The engine still sorts: here it compares cells, which look at the
// token of the rendering and then compare as it does.
internal static class SortFunction
{
    private static readonly IScriptCustomFunction Function =
        DynamicCustomFunction.Create(
            new Func<
                TemplateContext,
                SourceSpan,
                object?,
                string?,
                IEnumerable
            >(Sort)
        );

    // A copy of the functions that belongs to this context.
    public static void Use(TemplateContext context) =>
        ((ScriptObject)context.BuiltinObject["array"]!).SetValue(
            "sort",
            Function,
            true
        );

    // The parameter names are part of the function: a template can use them.
    private static IEnumerable Sort(
        TemplateContext context,
        SourceSpan span,
        object? list,
        string? member = null
    )
    {
        if (list is not IEnumerable items)
        {
            return ArrayFunctions.Sort(context, span, list, member);
        }
        IEnumerable sorted;
        try
        {
            sorted = ArrayFunctions.Sort(
                context,
                span,
                items.Cast<object?>().Select(item => Cell.Of(context, item)),
                member
            );
        }
        catch (InvalidOperationException)
        {
            // The sort of .NET wraps what a comparison throws.
            context.CheckAbort();
            throw;
        }
        return new ScriptArray(
            sorted
                .Cast<object?>()
                .Select(item => item is Cell cell ? cell.Value : item)
        );
    }

    // An item, or the member it is sorted by. Numbers stay as they are: the
    // engine compares those of different types itself.
    private sealed class Cell(TemplateContext context, object value)
        : ScriptObject(0, false),
            IComparable
    {
        public object Value => value;

        public static object? Of(TemplateContext context, object? value) =>
            value is null or ValueType ? value : new Cell(context, value);

        public int CompareTo(object? obj)
        {
            context.CheckAbort();
            return Comparer<object?>.Default.Compare(
                value,
                obj is Cell cell ? cell.Value : obj
            );
        }

        public override bool TryGetValue(
            TemplateContext? templateContext,
            SourceSpan span,
            string member,
            out object? found
        )
        {
            bool has = context
                .GetMemberAccessor(value)
                .TryGetValue(context, span, value, member, out found);
            found = Of(context, found);
            return has;
        }
    }
}
