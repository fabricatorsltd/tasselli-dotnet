using System.Text;
using Fabricators.Application.Mailing;
using MimeKit.Text;

namespace Fabricators.Mailing;

/// <summary>
/// Derives mail text from rendered HTML. It skips head, style, script, title,
/// template, hidden and display:none elements and any element marked
/// data-mail-text="skip", such as a preheader. A link becomes "label (url)"
/// for an http or https URL that differs from its label; an image-only link
/// is dropped.
/// </summary>
public sealed class HtmlMailTextDeriver : IMailTextDeriver
{
    public const int MaximumInputLength = 1_048_576;
    private const int MaximumDepth = 256;

    private static readonly HashSet<string> Skipped = new(
        ["head", "style", "script", "title", "template"],
        StringComparer.OrdinalIgnoreCase
    );
    private static readonly HashSet<string> Void = new(
        [
            "area",
            "base",
            "br",
            "col",
            "embed",
            "hr",
            "img",
            "input",
            "link",
            "meta",
            "source",
            "track",
            "wbr",
        ],
        StringComparer.OrdinalIgnoreCase
    );
    private static readonly HashSet<string> Paragraphs = new(
        [
            "p",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "ul",
            "ol",
            "table",
            "blockquote",
            "pre",
            "hr",
        ],
        StringComparer.OrdinalIgnoreCase
    );
    private static readonly HashSet<string> Lines = new(
        [
            "br",
            "div",
            "tr",
            "section",
            "article",
            "header",
            "footer",
            "main",
            "nav",
            "aside",
            "address",
            "center",
            "dl",
            "dt",
            "dd",
            "figure",
            "figcaption",
        ],
        StringComparer.OrdinalIgnoreCase
    );

    public string Derive(string html)
    {
        ArgumentNullException.ThrowIfNull(html);
        if (html.Length > MaximumInputLength)
        {
            throw new TemplateLimitException(TemplateLimit.Output);
        }
        var output = new StringBuilder(html.Length);
        string? skipped = null;
        int skip = 0;
        Link? link = null;
        using var reader = new StringReader(html);
        var tokenizer = new HtmlTokenizer(reader);
        while (tokenizer.ReadNextToken(out HtmlToken token))
        {
            if (token is HtmlDataToken data)
            {
                if (skipped is null && data.Kind == HtmlTokenKind.Data)
                {
                    // Source line breaks are whitespace; only tags break lines.
                    foreach (char character in data.Data)
                    {
                        output.Append(
                            char.IsWhiteSpace(character) ? ' ' : character
                        );
                    }
                }
                continue;
            }
            if (token is not HtmlTagToken tag)
            {
                continue;
            }
            bool isVoid = Void.Contains(tag.Name) || tag.IsEmptyElement;
            if (skipped is not null)
            {
                // Only the skipped element's own name nests, so an unclosed
                // child inside it cannot hide the rest of the body.
                if (
                    !isVoid
                    && tag.Name.Equals(
                        skipped,
                        StringComparison.OrdinalIgnoreCase
                    )
                )
                {
                    skip += tag.IsEndTag ? -1 : 1;
                    if (skip > MaximumDepth)
                    {
                        throw new TemplateLimitException(TemplateLimit.Output);
                    }
                    if (skip == 0)
                    {
                        skipped = null;
                    }
                }
                continue;
            }
            if (!tag.IsEndTag && Hidden(tag))
            {
                if (!isVoid)
                {
                    skipped = tag.Name;
                    skip = 1;
                }
                continue;
            }
            string name = tag.Name;
            if (name.Equals("a", StringComparison.OrdinalIgnoreCase))
            {
                if (!tag.IsEndTag)
                {
                    link = new(Href(tag), output.Length);
                }
                else if (link is { } open)
                {
                    Close(output, open);
                    link = null;
                }
            }
            else if (
                !tag.IsEndTag
                && name.Equals("li", StringComparison.OrdinalIgnoreCase)
            )
            {
                output.Append("\n- ");
            }
            else if (Paragraphs.Contains(name))
            {
                output.Append("\n\n");
            }
            else if (Lines.Contains(name))
            {
                output.Append('\n');
            }
            else if (
                !tag.IsEndTag
                && (
                    name.Equals("td", StringComparison.OrdinalIgnoreCase)
                    || name.Equals("th", StringComparison.OrdinalIgnoreCase)
                )
            )
            {
                output.Append(' ');
            }
        }
        if (link is { } unclosed)
        {
            Close(output, unclosed);
        }
        string text = Clean(output.ToString());
        return text.Length > html.Length ? text[..html.Length] : text;
    }

    private static bool Hidden(HtmlTagToken tag)
    {
        if (Skipped.Contains(tag.Name))
        {
            return true;
        }
        foreach (HtmlAttribute attribute in tag.Attributes)
        {
            string value = attribute.Value ?? "";
            if (
                attribute.Name.Equals(
                    "hidden",
                    StringComparison.OrdinalIgnoreCase
                )
                || attribute.Name.Equals(
                    "data-mail-text",
                    StringComparison.OrdinalIgnoreCase
                )
                    && value
                        .Trim()
                        .Equals("skip", StringComparison.OrdinalIgnoreCase)
                || attribute.Name.Equals(
                    "style",
                    StringComparison.OrdinalIgnoreCase
                )
                    && value
                        .Replace(" ", "", StringComparison.Ordinal)
                        .Contains(
                            "display:none",
                            StringComparison.OrdinalIgnoreCase
                        )
            )
            {
                return true;
            }
        }
        return false;
    }

    private static string? Href(HtmlTagToken tag)
    {
        foreach (HtmlAttribute attribute in tag.Attributes)
        {
            if (
                attribute.Name.Equals(
                    "href",
                    StringComparison.OrdinalIgnoreCase
                )
            )
            {
                string value = (attribute.Value ?? "").Trim();
                return
                    Uri.TryCreate(value, UriKind.Absolute, out Uri? uri)
                    && (
                        uri.Scheme == Uri.UriSchemeHttps
                        || uri.Scheme == Uri.UriSchemeHttp
                    )
                    ? value
                    : null;
            }
        }
        return null;
    }

    // An anchor without visible text, such as an image-only link, is dropped.
    private static void Close(StringBuilder output, Link link)
    {
        string label = Collapse(
            output.ToString(link.Start, output.Length - link.Start)
        );
        if (label.Length == 0)
        {
            output.Length = link.Start;
            return;
        }
        if (
            link.Href is { } href
            && !string.Equals(label, href, StringComparison.OrdinalIgnoreCase)
        )
        {
            output.Append(" (").Append(href).Append(')');
        }
    }

    private static string Clean(string text)
    {
        var lines = new List<string>();
        int blank = 0;
        foreach (
            string raw in text.Replace("\r", "", StringComparison.Ordinal)
                .Split('\n')
        )
        {
            string line = Collapse(raw);
            if (line.Length == 0)
            {
                if (lines.Count > 0 && blank++ < 1)
                {
                    lines.Add("");
                }
                continue;
            }
            blank = 0;
            lines.Add(line);
        }
        while (lines.Count > 0 && lines[^1].Length == 0)
        {
            lines.RemoveAt(lines.Count - 1);
        }
        return string.Join('\n', lines);
    }

    private static string Collapse(string value)
    {
        var builder = new StringBuilder(value.Length);
        bool space = false;
        foreach (char character in value)
        {
            if (char.IsWhiteSpace(character))
            {
                space = builder.Length > 0;
                continue;
            }
            if (space)
            {
                builder.Append(' ');
                space = false;
            }
            builder.Append(character);
        }
        return builder.ToString();
    }

    private readonly record struct Link(string? Href, int Start);
}
