using System.Text.Json;
using Tasselli.Application.Mailing;
using Tasselli.Templating.Scriban;

namespace Tasselli.Integrations.Tests;

public sealed class TemplateFieldNameTests
{
    private const string Data =
        """{"fields":{"<b>R&D</b>":"a<b","citt\u00E0":"Roma","It's":"1"}}""";

    [Theory]
    [InlineData(
        "{{ for f in fields }}{{ f.key }}={{ f.value }};{{ end }}",
        "&lt;b&gt;R&amp;D&lt;/b&gt;=a&lt;b;citt\u00E0=Roma;It&#39;s=1;"
    )]
    [InlineData(
        "{{ fields['<b>R&D</b>'] }}{{ fields.citt\u00E0 }}{{ fields[\"It's\"] }}",
        "a&lt;bRoma1"
    )]
    [InlineData("{{ object.has_key fields \"It's\" }}", "true")]
    public async Task FieldNamesAreEscapedInHtmlAndStillFound(
        string source,
        string expected
    ) =>
        Assert.Equal(
            expected,
            await RenderAsync(source, TemplateOutputKind.Html)
        );

    [Theory]
    [InlineData(TemplateOutputKind.Text)]
    [InlineData(TemplateOutputKind.HtmlExplicitEscaping)]
    public async Task OtherKindsKeepTheNamesAsTheyAre(
        TemplateOutputKind kind
    ) =>
        Assert.Equal(
            "<b>R&D</b>,citt\u00E0,It's",
            await RenderAsync(
                "{{ fields | object.keys | array.join ',' }}",
                kind
            )
        );

    private static async Task<string> RenderAsync(
        string source,
        TemplateOutputKind kind
    )
    {
        using var renderer = new ScribanTemplateRenderer();
        return await renderer.RenderAsync(
            source,
            JsonDocument.Parse(Data).RootElement,
            kind
        );
    }
}
