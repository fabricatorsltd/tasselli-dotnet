using Scriban;
using Scriban.Functions;
using Scriban.Runtime;

namespace Tasselli.Templating.Scriban;

// The string functions whose search in the engine can take minutes in one call
// on a text a template builds itself: by culture, or without case. These search
// without a culture, which finds the same in ordinary texts, and look at the
// token of the rendering while they do.
internal static class TextSearchFunctions
{
    // Characters compared at most between two looks at the token.
    private const int Comparisons = 1 << 24;

    private static readonly (
        string Name,
        IScriptCustomFunction Function
    )[] Functions =
    [
        (
            "index_of",
            DynamicCustomFunction.Create(
                new Func<
                    TemplateContext,
                    string,
                    string,
                    int?,
                    int?,
                    string?,
                    int
                >(IndexOf)
            )
        ),
        (
            "replace_first",
            DynamicCustomFunction.Create(
                new Func<
                    TemplateContext,
                    string?,
                    string?,
                    string?,
                    bool,
                    string
                >(ReplaceFirst)
            )
        ),
        (
            "remove_first",
            DynamicCustomFunction.Create(
                new Func<TemplateContext, string?, string?, string?>(
                    RemoveFirst
                )
            )
        ),
        (
            "remove_last",
            DynamicCustomFunction.Create(
                new Func<TemplateContext, string?, string?, string?>(RemoveLast)
            )
        ),
    ];

    public static void Use(TemplateContext context)
    {
        // A copy that belongs to this context.
        var functions = (ScriptObject)context.BuiltinObject["string"]!;
        foreach ((string name, IScriptCustomFunction function) in Functions)
        {
            functions.SetValue(name, function, true);
        }
    }

    // The parameter names are part of the function: a template can use them.
    private static int IndexOf(
        TemplateContext context,
        string text,
        string search,
        int? startIndex = null,
        int? count = null,
        string? stringComparison = null
    )
    {
        ArgumentNullException.ThrowIfNull(text);
        ArgumentNullException.ThrowIfNull(search);
        int start = startIndex ?? 0;
        int found = Find(
            context,
            text.AsSpan(start, count ?? text.Length - start),
            search,
            WithoutCulture(stringComparison),
            false
        );
        return found < 0 ? found : start + found;
    }

    private static string ReplaceFirst(
        TemplateContext context,
        string? text,
        string? match,
        string? replace,
        bool fromEnd = false
    ) =>
        // The engine checks the length of the result here.
        StringFunctions.Append(
            context,
            Splice(context, text, match, replace, fromEnd),
            null
        );

    private static string? RemoveFirst(
        TemplateContext context,
        string? text,
        string? remove
    ) => Splice(context, text, remove, null, false);

    private static string? RemoveLast(
        TemplateContext context,
        string? text,
        string? remove
    ) => Splice(context, text, remove, null, true);

    private static string? Splice(
        TemplateContext context,
        string? text,
        string? match,
        string? replace,
        bool fromEnd
    )
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(match))
        {
            return text;
        }
        int found = Find(
            context,
            text,
            match,
            StringComparison.OrdinalIgnoreCase,
            fromEnd
        );
        return found < 0
            ? text
            : string.Concat(
                text.AsSpan(0, found),
                replace,
                text.AsSpan(found + match.Length)
            );
    }

    private static int Find(
        TemplateContext context,
        ReadOnlySpan<char> text,
        string value,
        StringComparison comparison,
        bool fromEnd
    )
    {
        if (value.Length == 0)
        {
            return 0;
        }
        int places = text.Length - value.Length + 1;
        int step = Math.Max(1, Comparisons / value.Length);
        for (int done = 0; done < places; done += step)
        {
            context.CheckAbort();
            int taken = Math.Min(step, places - done);
            int from = fromEnd ? places - done - taken : done;
            ReadOnlySpan<char> part = text.Slice(
                from,
                taken + value.Length - 1
            );
            int found = fromEnd
                ? part.LastIndexOf(value, comparison)
                : part.IndexOf(value, comparison);
            if (found >= 0)
            {
                return from + found;
            }
        }
        return -1;
    }

    private static StringComparison WithoutCulture(string? stringComparison) =>
        stringComparison is null ? StringComparison.Ordinal
        : !Enum.TryParse(stringComparison, out StringComparison named)
        || !Enum.IsDefined(named)
            ? throw new ArgumentException(
                "Not a StringComparison.",
                nameof(stringComparison)
            )
        : named
            is StringComparison.CurrentCultureIgnoreCase
                or StringComparison.InvariantCultureIgnoreCase
                or StringComparison.OrdinalIgnoreCase
            ? StringComparison.OrdinalIgnoreCase
        : StringComparison.Ordinal;
}
